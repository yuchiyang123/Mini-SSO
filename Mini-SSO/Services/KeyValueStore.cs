using StackExchange.Redis;

namespace Mini_SSO.Services
{
    /// <summary>
    /// TokenStore 底下的最小儲存介面。跟原本的 IDistributedCache 差在多了幾個
    /// 「原子操作」——讀了就刪（GetAndDelete）、不存在才寫（SetIfNotExists）、
    /// 計數器（Increment）——這些用「先讀再寫」兩步驟做的話，並行請求會互相
    /// 踩到（同一個 refresh token 被換兩次、驗證碼可以猜超過上限）。
    /// </summary>
    public interface IKeyValueStore
    {
        Task SetAsync(string key, string value, TimeSpan ttl);

        /// <summary>key 不存在才寫入，回傳是否真的寫進去了。</summary>
        Task<bool> SetIfNotExistsAsync(string key, string value, TimeSpan ttl);

        Task<string?> GetAsync(string key);

        /// <summary>一次往返讀多個 key，回傳順序跟傳入的 keys 相同。</summary>
        Task<string?[]> GetManyAsync(params string[] keys);

        /// <summary>讀出並刪除，兩個同時進來的呼叫只有一個拿得到值。</summary>
        Task<string?> GetAndDeleteAsync(string key);

        Task DeleteAsync(params string[] keys);

        /// <summary>
        /// 計數器加一並回傳新值。TTL 只在 key 被建立的那一次設定（固定視窗），
        /// 之後的呼叫不會把到期時間往後延。
        /// </summary>
        Task<long> IncrementAsync(string key, TimeSpan ttl);

        /// <summary>key 還剩多久到期；不存在或沒有設定到期時間回傳 null。</summary>
        Task<TimeSpan?> GetTimeToLiveAsync(string key);
    }

    public sealed class RedisKeyValueStore(IConnectionMultiplexer redis) : IKeyValueStore
    {
        // 用 Lua 而不是 GETDEL 指令：GETDEL 要 Redis 6.2 以上，Lua 在舊版也能跑，
        // 而且整段腳本在 Redis 端是原子執行的。
        private const string GetAndDeleteScript =
            "local v = redis.call('GET', KEYS[1]) "
            + "if v then redis.call('DEL', KEYS[1]) end "
            + "return v";

        private const string IncrementScript =
            "local c = redis.call('INCR', KEYS[1]) "
            + "if c == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end "
            + "return c";

        private IDatabase Db => redis.GetDatabase();

        public Task SetAsync(string key, string value, TimeSpan ttl) =>
            Db.StringSetAsync(key, value, Normalize(ttl));

        public Task<bool> SetIfNotExistsAsync(string key, string value, TimeSpan ttl) =>
            Db.StringSetAsync(key, value, Normalize(ttl), When.NotExists);

        public async Task<string?> GetAsync(string key) => await Db.StringGetAsync(key);

        public async Task<string?[]> GetManyAsync(params string[] keys)
        {
            var values = await Db.StringGetAsync(keys.Select(k => (RedisKey)k).ToArray());
            return values.Select(v => (string?)v).ToArray();
        }

        public async Task<string?> GetAndDeleteAsync(string key)
        {
            var result = await Db.ScriptEvaluateAsync(GetAndDeleteScript, [(RedisKey)key]);
            return result.IsNull ? null : (string?)result;
        }

        public Task DeleteAsync(params string[] keys) =>
            Db.KeyDeleteAsync(keys.Select(k => (RedisKey)k).ToArray());

        public async Task<long> IncrementAsync(string key, TimeSpan ttl)
        {
            var result = await Db.ScriptEvaluateAsync(
                IncrementScript,
                [(RedisKey)key],
                [(long)Normalize(ttl).TotalMilliseconds]
            );
            return (long)result;
        }

        public Task<TimeSpan?> GetTimeToLiveAsync(string key) => Db.KeyTimeToLiveAsync(key);

        private static TimeSpan Normalize(TimeSpan ttl) =>
            ttl <= TimeSpan.Zero ? TimeSpan.FromSeconds(1) : ttl;
    }
}
