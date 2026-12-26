using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Mini_SSO.Services
{
    /// <summary>
    /// 一條 refresh token 鏈（family）的狀態。同一次登入一路 rotate 出來的 refresh
    /// token 都共用同一個 FamilyId，access token 的 sid claim 也是它。
    /// </summary>
    /// <param name="FamilyIssuedAt">這次登入的時間（Unix 秒），rotate 不會改變。</param>
    /// <param name="AbsoluteExpiresAt">不管怎麼 rotate 都不能超過的期限（Unix 秒）。</param>
    public sealed record RefreshSession(
        Guid UserId,
        string FamilyId,
        long FamilyIssuedAt,
        long AbsoluteExpiresAt
    );

    public sealed record UsedRefreshToken(string FamilyId, long UsedAt, long AbsoluteExpiresAt);

    /// <summary>
    /// 用 Redis 存有 TTL、用完即丟的暫存資料：
    /// 1. 撤銷資訊：單一 access token（jti）、整條 refresh 鏈（family）、某使用者在某個
    ///    時間點之前簽發的全部 token。
    /// 2. Refresh token -> RefreshSession，以及「已經用過」的墓碑（偵測重複使用）。
    /// 3. Email 驗證碼 + 失敗次數。
    /// 4. 忘記密碼 token。
    /// 5. 登入失敗計數與鎖定、寄信冷卻。
    ///
    /// Refresh token 和忘記密碼 token 一律只存 SHA-256 雜湊當 key——Redis 的資料
    /// （或它的備份檔）就算外洩，也換不回可以直接拿來用的 token。
    /// </summary>
    public class TokenStore(IKeyValueStore store, TimeProvider? timeProvider = null)
    {
        // 時間一律從這裡拿（AuthService 也是），測試才能用假的時鐘驗證「過了寬限期」
        // 「超過絕對期限」這類行為。
        private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

        public DateTimeOffset UtcNow => clock.GetUtcNow();

        public long UnixNow() => UtcNow.ToUnixTimeSeconds();

        // v2：資料格式跟舊版（IDistributedCache 的 hash 結構）不相容，換前綴避免
        // 讀到舊格式的 key 而噴 WRONGTYPE。
        private const string Prefix = "mini-sso:v2:";
        private const string RevokedPrefix = Prefix + "revoked:";
        private const string RefreshPrefix = Prefix + "refresh:";
        private const string RefreshUsedPrefix = Prefix + "refresh-used:";
        private const string FamilyRevokedPrefix = Prefix + "family-revoked:";
        private const string UserRevokedBeforePrefix = Prefix + "user-revoked-before:";
        private const string EmailConfirmPrefix = Prefix + "emailconfirm:";
        private const string EmailConfirmAttemptsPrefix = Prefix + "emailconfirm-attempts:";
        private const string PasswordResetPrefix = Prefix + "pwreset:";
        private const string PasswordResetUserPrefix = Prefix + "pwreset-user:";
        private const string LoginFailPrefix = Prefix + "login-fail:";
        private const string LoginLockPrefix = Prefix + "login-lock:";
        private const string MailCooldownPrefix = Prefix + "mail-cooldown:";
        private const string MailHourlyPrefix = Prefix + "mail-hourly:";

        private static string Hash(string value) =>
            Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

        private TimeSpan Until(long unixSeconds)
        {
            var ttl = TimeSpan.FromSeconds(unixSeconds - UnixNow());
            return ttl <= TimeSpan.Zero ? TimeSpan.FromSeconds(1) : ttl;
        }

        // ---- Access token 撤銷 ----

        public Task RevokeAccessTokenAsync(string jti, DateTime expiresAtUtc) =>
            store.SetAsync(RevokedPrefix + jti, "1", expiresAtUtc - UtcNow.UtcDateTime);

        public async Task<bool> IsAccessTokenRevokedAsync(string jti) =>
            await store.GetAsync(RevokedPrefix + jti) is not null;

        /// <summary>
        /// 驗證 access token 時用：一次往返同時檢查「這顆 token 被登出了」、
        /// 「這個使用者在簽發之後改過密碼／登出全部裝置」、「這條登入鏈被作廢了」。
        /// </summary>
        public async Task<bool> IsAccessTokenRejectedAsync(
            string jti,
            Guid userId,
            string? sessionId,
            long issuedAt
        )
        {
            var keys = new List<string>
            {
                RevokedPrefix + jti,
                UserRevokedBeforePrefix + userId.ToString("N"),
            };
            if (!string.IsNullOrEmpty(sessionId))
            {
                keys.Add(FamilyRevokedPrefix + sessionId);
            }

            var values = await store.GetManyAsync([.. keys]);

            if (values[0] is not null)
            {
                return true;
            }

            if (
                long.TryParse(values[1], CultureInfo.InvariantCulture, out var revokedBefore)
                && issuedAt < revokedBefore
            )
            {
                return true;
            }

            return values.Length > 2 && values[2] is not null;
        }

        // ---- 整個使用者 / 整條登入鏈的撤銷 ----

        /// <summary>
        /// 讓這個使用者「現在以前」簽發的所有 access / refresh token 全部失效
        /// （改密碼、登出全部裝置時用）。+1 秒是因為 iat 只有秒級精度，確保同一秒
        /// 內稍早簽出去的 token 也算在內。
        /// </summary>
        public Task RevokeAllForUserAsync(Guid userId, TimeSpan ttl) =>
            store.SetAsync(
                UserRevokedBeforePrefix + userId.ToString("N"),
                (UnixNow() + 1).ToString(CultureInfo.InvariantCulture),
                ttl
            );

        public async Task<long> GetUserRevokedBeforeAsync(Guid userId)
        {
            var value = await store.GetAsync(UserRevokedBeforePrefix + userId.ToString("N"));
            return long.TryParse(value, CultureInfo.InvariantCulture, out var n) ? n : 0;
        }

        public Task RevokeFamilyAsync(string familyId, long absoluteExpiresAt) =>
            store.SetAsync(FamilyRevokedPrefix + familyId, "1", Until(absoluteExpiresAt));

        public async Task<bool> IsFamilyRevokedAsync(string familyId) =>
            await store.GetAsync(FamilyRevokedPrefix + familyId) is not null;

        // ---- Refresh token ----

        public Task StoreRefreshTokenAsync(string refreshToken, RefreshSession session, TimeSpan ttl) =>
            store.SetAsync(
                RefreshPrefix + Hash(refreshToken),
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"{session.UserId:N}|{session.FamilyId}|{session.FamilyIssuedAt}|{session.AbsoluteExpiresAt}"
                ),
                ttl
            );

        /// <summary>
        /// 取出並刪除（原子操作）——同一個 refresh token 就算被兩個請求同時送進來，
        /// 也只有一個拿得到，不會換出兩組 token。
        /// </summary>
        public async Task<RefreshSession?> TakeRefreshTokenAsync(string refreshToken)
        {
            var value = await store.GetAndDeleteAsync(RefreshPrefix + Hash(refreshToken));
            var parts = value?.Split('|');
            if (
                parts is { Length: 4 }
                && Guid.TryParseExact(parts[0], "N", out var userId)
                && long.TryParse(parts[2], CultureInfo.InvariantCulture, out var issuedAt)
                && long.TryParse(parts[3], CultureInfo.InvariantCulture, out var absoluteExpiresAt)
            )
            {
                return new RefreshSession(userId, parts[1], issuedAt, absoluteExpiresAt);
            }

            return null;
        }

        /// <summary>
        /// 留一個「這個 refresh token 已經被換過了」的記號。之後如果同一個 token
        /// 又被拿來用，就知道它是從哪條鏈外流的，可以把整條鏈作廢。
        /// </summary>
        public Task MarkRefreshTokenUsedAsync(string refreshToken, RefreshSession session, TimeSpan ttl) =>
            store.SetAsync(
                RefreshUsedPrefix + Hash(refreshToken),
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"{session.FamilyId}|{UnixNow()}|{session.AbsoluteExpiresAt}"
                ),
                ttl
            );

        public async Task<UsedRefreshToken?> GetUsedRefreshTokenAsync(string refreshToken)
        {
            var value = await store.GetAsync(RefreshUsedPrefix + Hash(refreshToken));
            var parts = value?.Split('|');
            if (
                parts is { Length: 3 }
                && long.TryParse(parts[1], CultureInfo.InvariantCulture, out var usedAt)
                && long.TryParse(parts[2], CultureInfo.InvariantCulture, out var absoluteExpiresAt)
            )
            {
                return new UsedRefreshToken(parts[0], usedAt, absoluteExpiresAt);
            }

            return null;
        }

        // ---- Email 驗證碼 ----

        public async Task StoreEmailConfirmCodeAsync(Guid userId, string code, TimeSpan ttl)
        {
            // 新的一組碼要連同失敗次數一起歸零，否則猜滿之後重寄，馬上又是鎖住的。
            await store.DeleteAsync(EmailConfirmAttemptsPrefix + userId);
            await store.SetAsync(EmailConfirmPrefix + userId, code, ttl);
        }

        public Task<string?> GetEmailConfirmCodeAsync(Guid userId) =>
            store.GetAsync(EmailConfirmPrefix + userId);

        public Task RevokeEmailConfirmCodeAsync(Guid userId) =>
            store.DeleteAsync(EmailConfirmPrefix + userId, EmailConfirmAttemptsPrefix + userId);

        /// <summary>記一次失敗的驗證碼嘗試，回傳目前累積的次數（原子遞增）。</summary>
        public Task<long> IncrementEmailConfirmAttemptsAsync(Guid userId, TimeSpan ttl) =>
            store.IncrementAsync(EmailConfirmAttemptsPrefix + userId, ttl);

        // ---- 忘記密碼 token ----

        /// <summary>
        /// 存一個新的重設 token。同一個使用者同時只會有一個有效連結——申請新的，
        /// 舊的那封信裡的連結就立刻失效。
        /// </summary>
        public async Task StorePasswordResetTokenAsync(string token, Guid userId, TimeSpan ttl)
        {
            var hash = Hash(token);
            var pointerKey = PasswordResetUserPrefix + userId.ToString("N");

            var previous = await store.GetAsync(pointerKey);
            if (previous is not null && previous != hash)
            {
                await store.DeleteAsync(PasswordResetPrefix + previous);
            }

            await store.SetAsync(PasswordResetPrefix + hash, $"{userId:N}|0", ttl);
            await store.SetAsync(pointerKey, hash, ttl);
        }

        /// <summary>
        /// 把 token 標成「已開封」並把效期縮短成 activeTtl。只會縮短、不會延長：
        /// 已經開封過的再呼叫一次不會重新計時，否則一直呼叫就能讓連結永遠有效。
        /// </summary>
        public async Task<bool> ActivatePasswordResetTokenAsync(string token, TimeSpan activeTtl)
        {
            var key = PasswordResetPrefix + Hash(token);
            if (!TryParsePasswordReset(await store.GetAsync(key), out var userId, out var activated))
            {
                return false;
            }

            if (activated)
            {
                return true;
            }

            var remaining = await store.GetTimeToLiveAsync(key);
            var ttl = remaining is { } r && r < activeTtl ? r : activeTtl;
            await store.SetAsync(key, $"{userId:N}|1", ttl);
            return true;
        }

        /// <summary>只看 token 對應到哪個使用者，不消耗它。</summary>
        public async Task<Guid?> GetUserIdForPasswordResetTokenAsync(string token)
        {
            var value = await store.GetAsync(PasswordResetPrefix + Hash(token));
            return TryParsePasswordReset(value, out var userId, out _) ? userId : null;
        }

        /// <summary>取出並刪除（原子操作），保證一個連結只能成功重設一次。</summary>
        public async Task<Guid?> TakePasswordResetTokenAsync(string token)
        {
            var value = await store.GetAndDeleteAsync(PasswordResetPrefix + Hash(token));
            if (!TryParsePasswordReset(value, out var userId, out _))
            {
                return null;
            }

            await store.DeleteAsync(PasswordResetUserPrefix + userId.ToString("N"));
            return userId;
        }

        private static bool TryParsePasswordReset(string? value, out Guid userId, out bool activated)
        {
            userId = default;
            activated = false;

            var parts = value?.Split('|');
            if (parts is not { Length: 2 } || !Guid.TryParseExact(parts[0], "N", out userId))
            {
                return false;
            }

            activated = parts[1] == "1";
            return true;
        }

        // ---- 登入失敗計數 / 鎖定 ----

        /// <summary>還在鎖定中的話回傳剩餘時間，否則 null。</summary>
        public Task<TimeSpan?> GetLoginLockAsync(string scope, string id) =>
            store.GetTimeToLiveAsync(LoginLockPrefix + scope + ":" + id);

        /// <summary>
        /// 記一次登入失敗；在 window 內累積到 maxFailures 次就鎖 lockDuration，
        /// 回傳這次是否觸發了鎖定。
        /// </summary>
        public async Task<bool> RecordLoginFailureAsync(
            string scope,
            string id,
            int maxFailures,
            TimeSpan window,
            TimeSpan lockDuration
        )
        {
            var failKey = LoginFailPrefix + scope + ":" + id;
            var count = await store.IncrementAsync(failKey, window);
            if (count < maxFailures)
            {
                return false;
            }

            await store.SetAsync(LoginLockPrefix + scope + ":" + id, "1", lockDuration);
            await store.DeleteAsync(failKey);
            return true;
        }

        public Task ClearLoginFailuresAsync(string scope, string id) =>
            store.DeleteAsync(LoginFailPrefix + scope + ":" + id);

        public Task ClearLoginLockAsync(string scope, string id) =>
            store.DeleteAsync(
                LoginFailPrefix + scope + ":" + id,
                LoginLockPrefix + scope + ":" + id
            );

        // ---- 寄信冷卻 ----

        /// <summary>
        /// 同一個收件信箱：cooldown 內只寄一封、一小時內最多 maxPerHour 封。
        /// 回傳 false 代表這次不該寄。跟端點上以 IP 分桶的限流互補——那個擋的是
        /// 「同一個來源狂打」，這個擋的是「很多來源一起轟炸同一個信箱」。
        /// </summary>
        public async Task<bool> TryAcquireEmailSlotAsync(string email, TimeSpan cooldown, int maxPerHour)
        {
            var hash = Hash(email.Trim().ToLowerInvariant());
            if (!await store.SetIfNotExistsAsync(MailCooldownPrefix + hash, "1", cooldown))
            {
                return false;
            }

            var count = await store.IncrementAsync(MailHourlyPrefix + hash, TimeSpan.FromHours(1));
            return count <= maxPerHour;
        }
    }
}
