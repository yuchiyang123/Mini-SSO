using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Mini_SSO.Common.Enums;
using Mini_SSO.Common.Exceptions;
using Mini_SSO.Controllers;
using Mini_SSO.Model.Dtos;
using Mini_SSO.Model.Entities;
using Mini_SSO.Services;

namespace Mini_SSO.Tests;

// 針對「被偷走的 token／被搶註的帳號／被濫用的寄信」這些攻擊情境的測試。
// 跟 AuthServiceTests.cs 是同一個類別（partial），共用那邊的建立工具。
public partial class AuthServiceTests
{
    // 模擬 JwtBearer 驗完簽章後的那一步：這顆 access token 現在還算不算數。
    private static Task<bool> IsRejectedAsync(AuthService service, string accessToken)
    {
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(accessToken);
        return service.IsAccessTokenRejectedAsync(
            jwt.Id,
            Guid.Parse(jwt.Subject),
            jwt.Claims.FirstOrDefault(c => c.Type == "sid")?.Value,
            long.Parse(jwt.Claims.First(c => c.Type == "iat").Value)
        );
    }

    // ---- Refresh token ----

    [Fact]
    public async Task RefreshAsync_ReuseAfterGracePeriod_RevokesWholeSession()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var env = new TestEnv();
        var service = CreateService(context, env);

        var first = await service.IssueSessionAsync(user.UserId, 30);
        var second = await service.RefreshAsync(first.RefreshToken, 30);
        Assert.NotNull(second);

        // 過了一陣子，已經換掉的那顆又被拿來用——代表它同時在兩個人手上。
        env.Clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Null(await service.RefreshAsync(first.RefreshToken, 30));

        // 整條登入鏈一起作廢：先換到新 token 的那一方（可能是攻擊者）也不能再用。
        Assert.Null(await service.RefreshAsync(second.RefreshToken, 30));
        Assert.True(await IsRejectedAsync(service, second.AccessToken));
    }

    [Fact]
    public async Task RefreshAsync_ReuseWithinGracePeriod_DoesNotRevokeSession()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var env = new TestEnv();
        var service = CreateService(context, env);

        var first = await service.IssueSessionAsync(user.UserId, 30);
        var second = await service.RefreshAsync(first.RefreshToken, 30);
        Assert.NotNull(second);

        // 兩個分頁幾乎同時 refresh：慢的那個拿到 401，但不該把使用者整個登出。
        env.Clock.Advance(TimeSpan.FromSeconds(2));
        Assert.Null(await service.RefreshAsync(first.RefreshToken, 30));

        Assert.NotNull(await service.RefreshAsync(second.RefreshToken, 30));
    }

    [Fact]
    public async Task RefreshAsync_CannotOutliveAbsoluteSessionLimit()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var env = new TestEnv();
        var service = CreateService(context, env);
        var loginTime = env.Clock.GetUtcNow();

        var current = await service.IssueSessionAsync(user.UserId, 30);

        // 每 20 天換一次（都在 30 天的閒置期限內），照理可以一直換下去……
        for (var i = 0; i < 8; i++)
        {
            env.Clock.Advance(TimeSpan.FromDays(20));
            var next = await service.RefreshAsync(current.RefreshToken, 30);
            Assert.NotNull(next);
            Assert.True(next.RefreshExpiresAt <= loginTime.AddDays(180));
            current = next;
        }

        // ……但登入滿 180 天後，不管換得多勤快都要重新登入。
        env.Clock.Advance(TimeSpan.FromDays(20));
        Assert.Null(await service.RefreshAsync(current.RefreshToken, 30));
    }

    [Fact]
    public async Task TokenStore_TakeRefreshToken_SucceedsOnlyOnce()
    {
        var env = new TestEnv();
        var session = new RefreshSession(Guid.NewGuid(), "family", env.Tokens.UnixNow(), env.Tokens.UnixNow() + 3600);
        await env.Tokens.StoreRefreshTokenAsync("refresh-abc", session, TimeSpan.FromHours(1));

        Assert.Equal(session, await env.Tokens.TakeRefreshTokenAsync("refresh-abc"));
        Assert.Null(await env.Tokens.TakeRefreshTokenAsync("refresh-abc"));
    }

    [Fact]
    public async Task TokenStore_NeverStoresRawRefreshOrResetTokens()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var env = new TestEnv();
        var service = CreateService(context, env);

        var session = await service.IssueSessionAsync(user.UserId, 30);
        await service.RefreshAsync(session.RefreshToken, 30); // 也會留下「已用過」的記號
        await env.Tokens.StorePasswordResetTokenAsync("plain-reset-token", user.UserId, TimeSpan.FromHours(1));

        foreach (var (key, value) in env.Store.Snapshot())
        {
            Assert.DoesNotContain(session.RefreshToken, key);
            Assert.DoesNotContain(session.RefreshToken, value);
            Assert.DoesNotContain("plain-reset-token", key);
            Assert.DoesNotContain("plain-reset-token", value);
        }
    }

    // ---- 登出 / 撤銷 ----

    [Fact]
    public async Task LogoutAsync_WithOnlyRefreshToken_RevokesSession()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var service = CreateService(context);

        var session = await service.IssueSessionAsync(user.UserId, 30);

        // access token 已經過期的情況：手上只剩 refresh cookie，一樣要能登出。
        await service.LogoutAsync(jti: null, accessTokenExpiresAtUtc: null, sessionId: null, session.RefreshToken);

        Assert.Null(await service.RefreshAsync(session.RefreshToken, 30));
        Assert.True(await IsRejectedAsync(service, session.AccessToken));
    }

    [Fact]
    public async Task RevokeAllSessionsAsync_InvalidatesEverySessionButNotLaterLogins()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var env = new TestEnv();
        var service = CreateService(context, env);

        var laptop = await service.IssueSessionAsync(user.UserId, 30);
        var phone = await service.IssueSessionAsync(user.UserId, 90);

        await service.RevokeAllSessionsAsync(user.UserId);

        Assert.True(await IsRejectedAsync(service, laptop.AccessToken));
        Assert.True(await IsRejectedAsync(service, phone.AccessToken));
        Assert.Null(await service.RefreshAsync(laptop.RefreshToken, 30));
        Assert.Null(await service.RefreshAsync(phone.RefreshToken, 90));

        // 之後重新登入拿到的 token 不受影響。
        env.Clock.Advance(TimeSpan.FromSeconds(5));
        var again = await service.IssueSessionAsync(user.UserId, 30);
        Assert.False(await IsRejectedAsync(service, again.AccessToken));
        Assert.NotNull(await service.RefreshAsync(again.RefreshToken, 30));
    }

    [Fact]
    public async Task ResetPasswordAsync_RevokesExistingSessions()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context, userName: "hijacked");
        var env = new TestEnv();
        var service = CreateService(context, env);

        // 攻擊者已經登入了（或偷到了 token），本人發現後去重設密碼。
        var stolen = await service.IssueSessionAsync(user.UserId, 30);
        await env.Tokens.StorePasswordResetTokenAsync("reset-tok", user.UserId, TimeSpan.FromHours(24));

        Assert.True(await service.ResetPasswordAsync("reset-tok", "Brand-New-Passw0rd"));

        Assert.True(await IsRejectedAsync(service, stolen.AccessToken));
        Assert.Null(await service.RefreshAsync(stolen.RefreshToken, 30));
    }

    // ---- 重設密碼連結 ----

    [Fact]
    public async Task ActivatePasswordResetTokenAsync_CalledAgain_DoesNotExtendTheWindow()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context, userName: "slowpoke");
        var env = new TestEnv();
        await env.Tokens.StorePasswordResetTokenAsync("tok-act", user.UserId, TimeSpan.FromHours(24));
        var service = CreateService(context, env);

        Assert.True(await service.ActivatePasswordResetTokenAsync("tok-act"));

        // 4 分鐘後再呼叫一次：還在 5 分鐘內所以有效，但不能因此重新計時。
        env.Clock.Advance(TimeSpan.FromMinutes(4));
        Assert.True(await service.ActivatePasswordResetTokenAsync("tok-act"));

        env.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.False(await service.ResetPasswordAsync("tok-act", "Brand-New-Passw0rd"));
    }

    [Fact]
    public async Task PasswordResetToken_RequestingANewOne_InvalidatesThePreviousLink()
    {
        var env = new TestEnv();
        var userId = Guid.NewGuid();

        await env.Tokens.StorePasswordResetTokenAsync("older-link", userId, TimeSpan.FromHours(24));
        await env.Tokens.StorePasswordResetTokenAsync("newer-link", userId, TimeSpan.FromHours(24));

        Assert.Null(await env.Tokens.GetUserIdForPasswordResetTokenAsync("older-link"));
        Assert.Equal(userId, await env.Tokens.GetUserIdForPasswordResetTokenAsync("newer-link"));
    }

    [Fact]
    public async Task ResetPasswordAsync_RejectedWeakPassword_DoesNotConsumeTheLink()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context, userName: "retry");
        var env = new TestEnv();
        await env.Tokens.StorePasswordResetTokenAsync("tok-retry", user.UserId, TimeSpan.FromHours(24));
        var service = CreateService(context, env);

        await Assert.ThrowsAsync<DomainValidationException>(
            () => service.ResetPasswordAsync("tok-retry", "password123")
        );

        Assert.True(await service.ResetPasswordAsync("tok-retry", "Brand-New-Passw0rd"));
    }

    [Fact]
    public async Task ResetPasswordAsync_UnlocksALockedAccount()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context, userName: "lockedout");
        var env = new TestEnv();
        var service = CreateService(context, env);

        for (var i = 0; i < 5; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync("lockedout", "wrong-password", "5.5.5.5")
            );
        }

        await env.Tokens.StorePasswordResetTokenAsync("tok-unlock", user.UserId, TimeSpan.FromHours(24));
        Assert.True(await service.ResetPasswordAsync("tok-unlock", "Brand-New-Passw0rd"));

        Assert.True(await service.LoginAsync("lockedout", "Brand-New-Passw0rd", "5.5.5.5"));
    }

    // ---- 第三方登入綁定 ----

    [Fact]
    public async Task ExternalLoginAsync_LinkingToUnverifiedAccount_DiscardsItsPassword()
    {
        using var context = CreateContext();
        // 有人搶先用受害者的信箱註冊（設了他自己知道的密碼），但當然驗證不了信箱。
        var squatted = await SeedPasswordUserAsync(
            context,
            userName: "squatter",
            password: "attacker-knows-this",
            email: "victim@test.com",
            emailConfirmed: false
        );
        var service = CreateService(context);

        // 信箱真正的主人用 Google 登入，綁到了同一個帳號上。
        var userId = await service.ExternalLoginAsync(
            ProviderEnums.Google,
            "google-victim",
            "victim@test.com",
            "Victim"
        );

        Assert.Equal(squatted.UserId, userId);
        var user = await context.Users.SingleAsync();
        Assert.Null(user.PasswordHash);
        Assert.True(user.EmailConfirmed);

        // 搶註的人當初設的密碼不能拿來登入。
        await Assert.ThrowsAsync<DomainValidationException>(
            () => service.LoginAsync("squatter", "attacker-knows-this", "1.2.3.4")
        );
    }

    // ---- 註冊 / 寄信 ----

    [Fact]
    public async Task CreateUserAsync_AbandonedUnverifiedAccount_CanBeReclaimedAfter24Hours()
    {
        using var context = CreateContext();
        var env = new TestEnv();
        var service = CreateService(context, env);

        await service.CreateUserAsync(
            new CreateUserDto { UserName = "wanted-name", Password = "Squatter-Passw0rd", Email = "victim@test.com" }
        );
        var squatterId = (await context.Users.SingleAsync()).UserId;

        // 還在 24 小時內：原本那筆要留著（正式環境這時會撞唯一索引、回「已被使用」）。
        env.Clock.Advance(TimeSpan.FromHours(23));
        await service.CreateUserAsync(
            new CreateUserDto { UserName = "someone-else", Password = "Another-Passw0rd", Email = "other@test.com" }
        );
        Assert.True(await context.Users.AnyAsync(u => u.UserId == squatterId));

        // 超過 24 小時還沒驗證：信箱的主人來註冊時，舊的那筆讓位。
        env.Clock.Advance(TimeSpan.FromHours(2));
        await service.CreateUserAsync(
            new CreateUserDto { UserName = "real-owner", Password = "Owner-Passw0rd", Email = "victim@test.com" }
        );

        Assert.False(await context.Users.AnyAsync(u => u.UserId == squatterId));
        Assert.Equal("real-owner", (await context.Users.SingleAsync(u => u.Email == "victim@test.com")).UserName);
    }

    [Fact]
    public async Task CreateUserAsync_VerifiedAccount_IsNeverRemovedAsAbandoned()
    {
        using var context = CreateContext();
        var env = new TestEnv();
        var service = CreateService(context, env);

        await service.CreateUserAsync(
            new CreateUserDto { UserName = "keeper", Password = "Keeper-Passw0rd", Email = "keeper@test.com" }
        );
        var keeper = await context.Users.SingleAsync();
        keeper.EmailConfirmed = true;
        await context.SaveChangesAsync();

        env.Clock.Advance(TimeSpan.FromDays(30));
        await service.CreateUserAsync(
            new CreateUserDto { UserName = "keeper", Password = "Imposter-Passw0rd", Email = "keeper@test.com" }
        );

        Assert.True(await context.Users.AnyAsync(u => u.UserId == keeper.UserId));
    }

    [Fact]
    public async Task ResendEmailConfirmationAsync_WithinCooldown_KeepsTheExistingCode()
    {
        using var context = CreateContext();
        var env = new TestEnv();
        var service = CreateService(context, env);

        await service.CreateUserAsync(
            new CreateUserDto { UserName = "impatient", Password = "Tr1cky-Horse", Email = "impatient@test.com" }
        );
        var user = await context.Users.SingleAsync();
        var firstCode = await env.Tokens.GetEmailConfirmCodeAsync(user.UserId);
        Assert.NotNull(firstCode);

        // 連按好幾次「重寄」：冷卻時間內不寄新信，也不能把信箱裡那組碼作廢。
        for (var i = 0; i < 5; i++)
        {
            await service.ResendEmailConfirmationAsync("impatient");
        }

        Assert.Equal(firstCode, await env.Tokens.GetEmailConfirmCodeAsync(user.UserId));
        Assert.True(await service.ConfirmEmailAsync("impatient", firstCode));
    }

    [Fact]
    public async Task TokenStore_EmailSlot_EnforcesCooldownAndHourlyCap()
    {
        var env = new TestEnv();
        var cooldown = TimeSpan.FromSeconds(60);

        Assert.True(await env.Tokens.TryAcquireEmailSlotAsync("Victim@Test.com", cooldown, maxPerHour: 3));
        // 同一個信箱（大小寫、前後空白不同也算同一個）冷卻中。
        Assert.False(await env.Tokens.TryAcquireEmailSlotAsync(" victim@test.com ", cooldown, maxPerHour: 3));

        env.Clock.Advance(TimeSpan.FromSeconds(61));
        Assert.True(await env.Tokens.TryAcquireEmailSlotAsync("victim@test.com", cooldown, maxPerHour: 3));
        env.Clock.Advance(TimeSpan.FromSeconds(61));
        Assert.True(await env.Tokens.TryAcquireEmailSlotAsync("victim@test.com", cooldown, maxPerHour: 3));

        // 第 4 封：過了冷卻時間，但這一小時的額度用完了。
        env.Clock.Advance(TimeSpan.FromSeconds(61));
        Assert.False(await env.Tokens.TryAcquireEmailSlotAsync("victim@test.com", cooldown, maxPerHour: 3));

        // 別的信箱不受影響。
        Assert.True(await env.Tokens.TryAcquireEmailSlotAsync("someone-else@test.com", cooldown, maxPerHour: 3));
    }

    // ---- 密碼政策 ----

    [Theory]
    [InlineData("correct-horse-battery")]
    [InlineData("Tr1cky-Horse")]
    [InlineData("eightch1")]
    public void PasswordPolicy_AcceptsReasonablePasswords(string password) =>
        Assert.Null(PasswordPolicy.Check(password, "someuser"));

    [Theory]
    [InlineData("short1a")] // 7 碼
    [InlineData("1234567890")] // 沒有英文字母
    [InlineData("password123")] // 常見密碼
    [InlineData("ADMIN123")] // 常見密碼，大小寫不同也算
    [InlineData("SomeUser")] // 跟帳號一樣（不分大小寫）
    public void PasswordPolicy_RejectsWeakPasswords(string password) =>
        Assert.NotNull(PasswordPolicy.Check(password, "someuser"));

    [Fact]
    public void PasswordPolicy_RejectsOverlongPasswords() =>
        Assert.NotNull(PasswordPolicy.Check(new string('a', PasswordPolicy.MaxLength + 1)));

    // ---- JWT 金鑰 ----

    private static IConfiguration ConfigWith(params (string Key, string? Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.ToDictionary(v => v.Key, v => v.Value))
            .Build();

    [Theory]
    [InlineData("your-super-secret-key-at-least-32-chars")] // 舊 appsettings.json 的佔位值
    [InlineData("please-change-to-a-random-32+char-secret")] // .env.example 的佔位值
    [InlineData("too-short")]
    [InlineData("")]
    public void JwtSigningKeys_RejectsPlaceholderOrWeakKeys_OutsideDevelopment(string key) =>
        Assert.Throws<InvalidOperationException>(
            () => JwtSigningKeys.FromConfiguration(ConfigWith(("Jwt:Key", key)), allowInsecureKey: false)
        );

    [Fact]
    public void JwtSigningKeys_AllowsPlaceholderKey_InDevelopment()
    {
        var keys = JwtSigningKeys.FromConfiguration(
            ConfigWith(("Jwt:Key", "your-super-secret-key-at-least-32-chars")),
            allowInsecureKey: true
        );

        Assert.Equal(SecurityAlgorithms.HmacSha256, keys.Algorithm);
        Assert.Null(keys.PublicJwk);
    }

    // 跟 Program.cs 的 AddJwtBearer 用同一種 handler、同一組驗證參數，確認簽出來的
    // token 驗得過，而且 OnTokenValidated 要讀的 claim（sub / jti / iat / sid）在
    // 驗證後的 ClaimsPrincipal 上都拿得到。
    private static async Task<ClaimsPrincipal> ValidateLikeJwtBearerAsync(string token, JwtSigningKeys keys)
    {
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(
            token,
            new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                ValidIssuer = "test-issuer",
                ValidAudience = "test-audience",
                IssuerSigningKey = keys.ValidationKey,
                ValidAlgorithms = [keys.Algorithm],
            }
        );

        Assert.True(result.IsValid, result.Exception?.Message);
        return new ClaimsPrincipal(result.ClaimsIdentity);
    }

    [Fact]
    public async Task AccessToken_ValidatedLikeJwtBearer_ExposesTheClaimsRevocationNeeds()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var service = CreateService(context);
        var keys = JwtSigningKeys.FromConfiguration(CreateConfig(), allowInsecureKey: false);

        var session = await service.IssueSessionAsync(user.UserId, 30);
        var principal = await ValidateLikeJwtBearerAsync(session.AccessToken, keys);

        Assert.Equal(user.UserId, AuthController.GetUserId(principal));
        Assert.False(string.IsNullOrEmpty(principal.FindFirstValue("jti")));
        Assert.False(string.IsNullOrEmpty(AuthController.GetSessionId(principal)));
        Assert.True(long.TryParse(principal.FindFirstValue("iat"), out var issuedAt));
        Assert.InRange(issuedAt, DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeSeconds(), DateTimeOffset.UtcNow.AddMinutes(1).ToUnixTimeSeconds());
    }

    [Fact]
    public async Task JwtSigningKeys_RsaMode_SignsWithPrivateKey_AndPublishesOnlyThePublicKey()
    {
        using var rsa = RSA.Create(2048);
        // 模擬 .env 的寫法：整份 PEM 寫成一行，換行用字面上的 \n。
        var pemOnOneLine = rsa.ExportPkcs8PrivateKeyPem().Replace("\r", "").Replace("\n", "\\n");
        var config = new ConfigurationBuilder()
            .AddConfiguration(CreateConfig())
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Jwt:PrivateKeyPem"] = pemOnOneLine })
            .Build();

        var keys = JwtSigningKeys.FromConfiguration(config, allowInsecureKey: false);

        Assert.Equal(SecurityAlgorithms.RsaSha256, keys.Algorithm);
        Assert.NotNull(keys.PublicJwk);
        Assert.False(keys.PublicJwk.HasPrivateKey);
        Assert.False(string.IsNullOrEmpty(keys.PublicJwk.Kid));

        using var context = CreateContext();
        var service = new AuthService(
            context,
            config,
            new TestEnv().Tokens,
            CreateEmailService(),
            keys,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AuthService>.Instance
        );
        var userId = Guid.NewGuid();
        var token = service.GenerateeToken(userId.ToString(), "family-1");

        // 其他服務的角度：只拿 JWKS 上的公鑰（n、e）就能驗證。
        var publicOnly = JwtSigningKeys.FromConfiguration(config, allowInsecureKey: false);
        var fromJwks = new JsonWebKey
        {
            Kty = publicOnly.PublicJwk!.Kty,
            Kid = publicOnly.PublicJwk.Kid,
            N = publicOnly.PublicJwk.N,
            E = publicOnly.PublicJwk.E,
        };
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(
            token,
            new TokenValidationParameters
            {
                ValidIssuer = "test-issuer",
                ValidAudience = "test-audience",
                IssuerSigningKey = fromJwks,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            }
        );
        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.Equal(userId, AuthController.GetUserId(new ClaimsPrincipal(result.ClaimsIdentity)));

        // 換一把金鑰就驗不過。
        using var otherRsa = RSA.Create(2048);
        var forged = await new JsonWebTokenHandler().ValidateTokenAsync(
            token,
            new TokenValidationParameters
            {
                ValidIssuer = "test-issuer",
                ValidAudience = "test-audience",
                IssuerSigningKey = new RsaSecurityKey(otherRsa.ExportParameters(false)),
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            }
        );
        Assert.False(forged.IsValid);
    }

    [Fact]
    public void JwtSigningKeys_RejectsUndersizedRsaKeys()
    {
        using var rsa = RSA.Create(1024);
        var config = ConfigWith(("Jwt:PrivateKeyPem", rsa.ExportPkcs8PrivateKeyPem()));

        Assert.Throws<InvalidOperationException>(
            () => JwtSigningKeys.FromConfiguration(config, allowInsecureKey: false)
        );
    }
}
