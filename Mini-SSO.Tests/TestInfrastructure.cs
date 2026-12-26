using System.Globalization;
using Mini_SSO.Services;

namespace Mini_SSO.Tests;

/// <summary>可以手動往前撥的時鐘，用來測「過了 N 分鐘／N 天之後」的行為。</summary>
public sealed class TestClock : TimeProvider
{
    private DateTimeOffset now = DateTimeOffset.UtcNow;

    public override DateTimeOffset GetUtcNow() => now;

    public void Advance(TimeSpan by) => now += by;
}

/// <summary>
/// Redis 的記憶體版替身，讓這些測試不需要真的 Redis。語意對齊 RedisKeyValueStore：
/// 過期的 key 視同不存在、Increment 只在建立時設定 TTL。
/// </summary>
public sealed class InMemoryKeyValueStore(TimeProvider clock) : IKeyValueStore
{
    private readonly Dictionary<string, (string Value, DateTimeOffset ExpiresAt)> data = [];
    private readonly Lock gate = new();

    /// <summary>目前還沒過期的所有 key／value（給「原始 token 不該出現在儲存層」這類測試用）。</summary>
    public IReadOnlyDictionary<string, string> Snapshot()
    {
        lock (gate)
        {
            var now = clock.GetUtcNow();
            return data.Where(e => e.Value.ExpiresAt > now)
                .ToDictionary(e => e.Key, e => e.Value.Value);
        }
    }

    private bool TryGetLive(string key, out string value)
    {
        if (data.TryGetValue(key, out var entry) && entry.ExpiresAt > clock.GetUtcNow())
        {
            value = entry.Value;
            return true;
        }

        data.Remove(key);
        value = string.Empty;
        return false;
    }

    private DateTimeOffset ExpiryFor(TimeSpan ttl) =>
        clock.GetUtcNow() + (ttl <= TimeSpan.Zero ? TimeSpan.FromSeconds(1) : ttl);

    public Task SetAsync(string key, string value, TimeSpan ttl)
    {
        lock (gate)
        {
            data[key] = (value, ExpiryFor(ttl));
        }
        return Task.CompletedTask;
    }

    public Task<bool> SetIfNotExistsAsync(string key, string value, TimeSpan ttl)
    {
        lock (gate)
        {
            if (TryGetLive(key, out _))
            {
                return Task.FromResult(false);
            }

            data[key] = (value, ExpiryFor(ttl));
            return Task.FromResult(true);
        }
    }

    public Task<string?> GetAsync(string key)
    {
        lock (gate)
        {
            return Task.FromResult(TryGetLive(key, out var value) ? value : null);
        }
    }

    public Task<string?[]> GetManyAsync(params string[] keys)
    {
        lock (gate)
        {
            return Task.FromResult(
                keys.Select(k => TryGetLive(k, out var value) ? value : null).ToArray()
            );
        }
    }

    public Task<string?> GetAndDeleteAsync(string key)
    {
        lock (gate)
        {
            if (!TryGetLive(key, out var value))
            {
                return Task.FromResult<string?>(null);
            }

            data.Remove(key);
            return Task.FromResult<string?>(value);
        }
    }

    public Task DeleteAsync(params string[] keys)
    {
        lock (gate)
        {
            foreach (var key in keys)
            {
                data.Remove(key);
            }
        }
        return Task.CompletedTask;
    }

    public Task<long> IncrementAsync(string key, TimeSpan ttl)
    {
        lock (gate)
        {
            if (TryGetLive(key, out var current))
            {
                var next = long.Parse(current, CultureInfo.InvariantCulture) + 1;
                data[key] = (next.ToString(CultureInfo.InvariantCulture), data[key].ExpiresAt);
                return Task.FromResult(next);
            }

            data[key] = ("1", ExpiryFor(ttl));
            return Task.FromResult(1L);
        }
    }

    public Task<TimeSpan?> GetTimeToLiveAsync(string key)
    {
        lock (gate)
        {
            return Task.FromResult<TimeSpan?>(
                TryGetLive(key, out _) ? data[key].ExpiresAt - clock.GetUtcNow() : null
            );
        }
    }
}
