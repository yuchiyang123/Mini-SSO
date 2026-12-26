using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Mini_SSO.Common.Enums;
using Mini_SSO.Common.Exceptions;
using Mini_SSO.Model.Dtos;
using Mini_SSO.Model.Entities;
using Mini_SSO.Services;

namespace Mini_SSO.Tests;

public partial class AuthServiceTests
{
    private static AuthContext CreateContext()
    {
        var options = new DbContextOptionsBuilder<AuthContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new AuthContext(options);
    }

    private static IConfiguration CreateConfig() =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["Jwt:Key"] = "unit-test-super-secret-key-at-least-32-chars",
                    ["Jwt:Issuer"] = "test-issuer",
                    ["Jwt:Audience"] = "test-audience",
                    ["Jwt:ExpireMinutes"] = "60",
                    ["Jwt:RefreshExpireDays"] = "30",
                }
            )
            .Build();

    // 一組測試共用的「Redis 替身 + 時鐘」。大部分測試用 CreateService(context) 就好；
    // 需要在兩次呼叫之間撥時鐘、或直接看儲存層內容的，自己 new 一個 TestEnv 傳進去。
    private sealed class TestEnv
    {
        public TestClock Clock { get; } = new();
        public InMemoryKeyValueStore Store { get; }
        public TokenStore Tokens { get; }

        public TestEnv()
        {
            Store = new InMemoryKeyValueStore(Clock);
            Tokens = new TokenStore(Store, Clock);
        }
    }

    // Email:Resend:ApiKey is left unset in CreateConfig(), so EmailService logs a
    // warning and returns early — nothing is queued or sent, safe for unit tests.
    private static EmailService CreateEmailService() =>
        new(new EmailQueue(), CreateConfig(), NullLogger<EmailService>.Instance);

    private static AuthService CreateService(AuthContext context) => CreateService(context, new TestEnv());

    private static AuthService CreateService(AuthContext context, TestEnv env) =>
        new(
            context,
            CreateConfig(),
            env.Tokens,
            CreateEmailService(),
            JwtSigningKeys.FromConfiguration(CreateConfig(), allowInsecureKey: false),
            NullLogger<AuthService>.Instance
        );

    private static async Task<Users> SeedPasswordUserAsync(
        AuthContext context,
        string userName = "admin",
        string password = "admin123",
        string email = "admin@test.com",
        bool emailConfirmed = true
    )
    {
        var hasher = new PasswordHasher<Users>();
        var user = new Users
        {
            UserName = userName,
            Email = email,
            PasswordHash = hasher.HashPassword(null!, password),
            EmailConfirmed = emailConfirmed,
        };
        context.Users.Add(user);
        await context.SaveChangesAsync();
        return user;
    }

    [Fact]
    public async Task LoginAsync_ValidCredentials_ReturnsTrue()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        var service = CreateService(context);

        var result = await service.LoginAsync("admin", "admin123", "1.2.3.4");

        Assert.True(result);
    }

    [Fact]
    public async Task LoginAsync_WrongPassword_ThrowsDomainValidationException()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        var service = CreateService(context);

        await Assert.ThrowsAsync<DomainValidationException>(
            () => service.LoginAsync("admin", "wrong-password", "1.2.3.4")
        );
    }

    [Fact]
    public async Task LoginAsync_UnconfirmedEmail_ThrowsDomainValidationException()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context, emailConfirmed: false);
        var service = CreateService(context);

        // Correct password, just not verified yet — must still fail, distinctly
        // from a wrong-password failure so the frontend can tell them apart.
        var ex = await Assert.ThrowsAsync<DomainValidationException>(
            () => service.LoginAsync("admin", "admin123", "1.2.3.4")
        );
        Assert.Contains("EmailConfirmed", ex.Errors.Keys);
    }

    [Fact]
    public async Task LoginAsync_UnconfirmedEmail_DoesNotCountAsFailedAttempt()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context, emailConfirmed: false);
        var service = CreateService(context);

        // 密碼是對的，只是信箱還沒驗證——重複幾次都不該累積成鎖定（鎖定的話
        // 這裡會變成 TooManyRequestsException）。
        for (var i = 0; i < 8; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync("admin", "admin123", "9.9.9.9")
            );
        }
    }

    [Fact]
    public async Task LoginAsync_UnknownUser_ThrowsDomainValidationException()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        await Assert.ThrowsAsync<DomainValidationException>(
            () => service.LoginAsync("does-not-exist", "whatever", "1.2.3.4")
        );
    }

    [Fact]
    public async Task LoginAsync_SsoOnlyAccountNoPassword_DoesNotThrowNullRef_FailsLikeWrongPassword()
    {
        using var context = CreateContext();
        context.Users.Add(
            new Users
            {
                UserName = "ssoUser",
                Email = "sso@test.com",
                PasswordHash = null,
            }
        );
        await context.SaveChangesAsync();
        var service = CreateService(context);

        await Assert.ThrowsAsync<DomainValidationException>(
            () => service.LoginAsync("ssoUser", "anything", "1.2.3.4")
        );
    }

    [Fact]
    public async Task LoginAsync_FiveFailures_LocksOutSixthAttemptEvenWithCorrectPassword()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        var service = CreateService(context);
        const string ip = "9.9.9.9";

        for (var i = 0; i < 5; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync("admin", "wrong-password", ip)
            );
        }

        var ex = await Assert.ThrowsAsync<TooManyRequestsException>(
            () => service.LoginAsync("admin", "admin123", ip)
        );
        Assert.True(ex.RetryAfterSeconds > 0);
    }

    [Fact]
    public async Task LoginAsync_AccountLockout_AppliesAcrossIps()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        var service = CreateService(context);

        // 每次換一個 IP 猜同一個帳號——只看 IP 的鎖定永遠擋不到這種猜法。
        for (var i = 0; i < 5; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync("admin", "wrong-password", $"10.0.0.{i}")
            );
        }

        await Assert.ThrowsAsync<TooManyRequestsException>(
            () => service.LoginAsync("admin", "admin123", "10.0.0.99")
        );
    }

    [Fact]
    public async Task LoginAsync_AccountLockout_DoesNotAffectOtherAccounts()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        await SeedPasswordUserAsync(context, userName: "other", email: "other@test.com");
        var service = CreateService(context);

        for (var i = 0; i < 5; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync("admin", "wrong-password", "1.1.1.1")
            );
        }

        // 同一個 IP（還沒到 IP 層的門檻）登入別的帳號不受影響。
        Assert.True(await service.LoginAsync("other", "admin123", "1.1.1.1"));
    }

    [Fact]
    public async Task LoginAsync_SuccessOnAnotherAccount_DoesNotResetVictimsFailureCount()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        await SeedPasswordUserAsync(context, userName: "attacker", email: "attacker@test.com");
        var service = CreateService(context);
        const string ip = "6.6.6.6";

        // 以前的繞過手法：每猜幾次受害者的密碼，就登入一次自己的帳號把計數歸零。
        for (var i = 0; i < 4; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync("admin", "wrong-password", ip)
            );
        }
        Assert.True(await service.LoginAsync("attacker", "admin123", ip));

        // 第 5 次失敗照樣觸發鎖定，之後就算密碼對了也進不去。
        await Assert.ThrowsAsync<DomainValidationException>(
            () => service.LoginAsync("admin", "wrong-password", ip)
        );
        await Assert.ThrowsAsync<TooManyRequestsException>(
            () => service.LoginAsync("admin", "admin123", ip)
        );
    }

    [Fact]
    public async Task LoginAsync_OwnSuccessResetsOwnFailureCount()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        var service = CreateService(context);
        const string ip = "3.3.3.3";

        // 本人打錯幾次後登入成功，之前的失敗不該繼續累積到下一次。
        for (var round = 0; round < 3; round++)
        {
            for (var i = 0; i < 4; i++)
            {
                await Assert.ThrowsAsync<DomainValidationException>(
                    () => service.LoginAsync("admin", "wrong-password", ip)
                );
            }

            Assert.True(await service.LoginAsync("admin", "admin123", ip));
        }
    }

    [Fact]
    public async Task LoginAsync_IpLockout_BlocksPasswordSprayingAcrossAccounts()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        var service = CreateService(context);
        const string ip = "7.7.7.7";

        // 同一個 IP 拿密碼去試一堆不同的帳號：每個帳號都只錯一次，帳號層的鎖定
        // 不會觸發，要靠 IP 層擋。
        for (var i = 0; i < 20; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync($"guess-{i}", "Spring2026!", ip)
            );
        }

        await Assert.ThrowsAsync<TooManyRequestsException>(
            () => service.LoginAsync("admin", "admin123", ip)
        );

        // 其他 IP 不受影響。
        Assert.True(await service.LoginAsync("admin", "admin123", "8.8.8.8"));
    }

    [Fact]
    public async Task LoginAsync_LockoutExpiresAfterLockDuration()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        var env = new TestEnv();
        var service = CreateService(context, env);

        for (var i = 0; i < 5; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync("admin", "wrong-password", "4.4.4.4")
            );
        }
        await Assert.ThrowsAsync<TooManyRequestsException>(
            () => service.LoginAsync("admin", "admin123", "4.4.4.4")
        );

        env.Clock.Advance(TimeSpan.FromMinutes(11));

        Assert.True(await service.LoginAsync("admin", "admin123", "4.4.4.4"));
    }

    [Fact]
    public async Task ExternalLoginAsync_NewProviderKey_CreatesNewUserWithoutPassword()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        var userId = await service.ExternalLoginAsync(
            ProviderEnums.Google,
            "google-sub-123",
            "newuser@test.com",
            "New User"
        );

        var user = await context.Users.SingleAsync(u => u.UserId == userId);
        Assert.Null(user.PasswordHash);
        Assert.Equal("newuser@test.com", user.Email);

        var login = await context.UserLogins.SingleAsync(l => l.UserId == userId);
        Assert.Equal(ProviderEnums.Google, login.Provider);
        Assert.Equal("google-sub-123", login.ProviderKey);
    }

    [Fact]
    public async Task ExternalLoginAsync_ExistingBinding_ReturnsSameUserWithoutDuplicating()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        var firstUserId = await service.ExternalLoginAsync(
            ProviderEnums.GitHub,
            "gh-456",
            "user@test.com",
            "User"
        );
        var secondUserId = await service.ExternalLoginAsync(
            ProviderEnums.GitHub,
            "gh-456",
            "user@test.com",
            "User"
        );

        Assert.Equal(firstUserId, secondUserId);
        Assert.Equal(1, await context.Users.CountAsync());
        Assert.Equal(1, await context.UserLogins.CountAsync());
    }

    [Fact]
    public async Task ExternalLoginAsync_ExistingEmailFromPasswordAccount_LinksInsteadOfDuplicating()
    {
        using var context = CreateContext();
        var existing = await SeedPasswordUserAsync(context, email: "shared@test.com");
        var service = CreateService(context);

        var userId = await service.ExternalLoginAsync(
            ProviderEnums.Google,
            "google-sub-999",
            "shared@test.com",
            "Shared"
        );

        Assert.Equal(existing.UserId, userId);
        Assert.Equal(1, await context.Users.CountAsync());
        Assert.NotNull((await context.Users.SingleAsync()).PasswordHash); // still a password account
    }

    [Fact]
    public async Task GetCurrentUserAsync_ReturnsExpectedShape()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var service = CreateService(context);

        var dto = await service.GetCurrentUserAsync(user.UserId);

        Assert.Equal(user.UserId, dto.UserId);
        Assert.Equal(user.UserName, dto.UserName);
        Assert.True(dto.HasPassword);
        Assert.Empty(dto.LinkedProviders);
    }

    [Fact]
    public async Task GetCurrentUserAsync_UnknownUser_ThrowsDomainNotFoundException()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        await Assert.ThrowsAsync<DomainNotFoundException>(
            () => service.GetCurrentUserAsync(Guid.NewGuid())
        );
    }

    [Fact]
    public async Task ValidUserName_AvailableVsTaken()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context, userName: "taken");
        var service = CreateService(context);

        Assert.False(await service.ValidUserName("taken"));
        Assert.True(await service.ValidUserName("free"));
    }

    [Fact]
    public async Task CreateUserAsync_HashesPassword()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        await service.CreateUserAsync(
            new CreateUserDto
            {
                UserName = "newbie",
                Password = "Tr1cky-Horse",
                Email = "newbie@test.com",
            }
        );

        var user = await context.Users.SingleAsync(u => u.UserName == "newbie");
        Assert.NotNull(user.PasswordHash);
        Assert.NotEqual("Tr1cky-Horse", user.PasswordHash);
    }

    [Fact]
    public async Task CreateUserAsync_NewAccountStartsUnconfirmed()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        await service.CreateUserAsync(
            new CreateUserDto
            {
                UserName = "newbie2",
                Password = "Tr1cky-Horse",
                Email = "newbie2@test.com",
            }
        );

        var user = await context.Users.SingleAsync(u => u.UserName == "newbie2");
        Assert.False(user.EmailConfirmed);
    }

    [Fact]
    public async Task ConfirmEmailAsync_UnknownUser_ReturnsFalse()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        Assert.False(await service.ConfirmEmailAsync("does-not-exist", "123456"));
    }

    [Fact]
    public async Task ConfirmEmailAsync_WrongCode_ReturnsFalse()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context, userName: "pending", emailConfirmed: false);
        var service = CreateService(context);
        // CreateUserAsync would have sent the real code by email; seeding directly
        // via SeedPasswordUserAsync bypasses that, so no code was ever stored —
        // any code should be rejected as "wrong/expired", not throw.
        Assert.False(await service.ConfirmEmailAsync("pending", "000000"));
    }

    [Fact]
    public async Task ResendEmailConfirmationAsync_AlreadyConfirmed_DoesNotThrow()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context, userName: "already-confirmed", emailConfirmed: true);
        var service = CreateService(context);

        // Should just no-op — a confirmed account has nothing to resend, and this
        // must not leak whether the account exists via a different response shape.
        await service.ResendEmailConfirmationAsync("already-confirmed");
    }

    [Fact]
    public async Task ForgotPasswordAsync_UnknownUser_DoesNotThrow()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        await service.ForgotPasswordAsync("does-not-exist", "https://example.com");
    }

    [Fact]
    public async Task ForgotPasswordAsync_SsoOnlyAccountNoPassword_DoesNotThrow()
    {
        using var context = CreateContext();
        context.Users.Add(new Users { UserName = "sso-only", Email = "sso@test.com", PasswordHash = null });
        await context.SaveChangesAsync();
        var service = CreateService(context);

        // No password to reset — must not send a reset link for it either.
        await service.ForgotPasswordAsync("sso-only", "https://example.com");
    }

    [Fact]
    public async Task ActivatePasswordResetTokenAsync_UnknownToken_ReturnsFalse()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        Assert.False(await service.ActivatePasswordResetTokenAsync("does-not-exist"));
    }

    [Fact]
    public async Task ActivatePasswordResetTokenAsync_ValidToken_ReturnsTrue()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context, userName: "activateme");
        var env = new TestEnv();
        await env.Tokens.StorePasswordResetTokenAsync("tok-123", user.UserId, TimeSpan.FromHours(24));
        var service = CreateService(context, env);

        Assert.True(await service.ActivatePasswordResetTokenAsync("tok-123"));
    }

    [Fact]
    public async Task ResetPasswordAsync_UnknownToken_ReturnsFalse()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        Assert.False(await service.ResetPasswordAsync("does-not-exist", "NewP@ss123"));
    }

    [Fact]
    public async Task ResetPasswordAsync_ValidToken_UpdatesPasswordAndIsSingleUse()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context, userName: "resetme", emailConfirmed: false);
        var env = new TestEnv();
        await env.Tokens.StorePasswordResetTokenAsync("tok-456", user.UserId, TimeSpan.FromHours(24));
        var service = CreateService(context, env);

        Assert.True(await service.ResetPasswordAsync("tok-456", "NewP@ss123"));

        var updated = await context.Users.SingleAsync(u => u.UserName == "resetme");
        var hasher = new PasswordHasher<Users>();
        Assert.NotEqual(
            PasswordVerificationResult.Failed,
            hasher.VerifyHashedPassword(updated, updated.PasswordHash!, "NewP@ss123")
        );
        // Resetting a password implicitly proves the registered email is reachable.
        Assert.True(updated.EmailConfirmed);

        // Token is single-use — a second attempt with the same token must fail.
        Assert.False(await service.ResetPasswordAsync("tok-456", "AnotherP@ss1"));
    }

    [Fact]
    public async Task ResetPasswordAsync_WeakPassword_ThrowsDomainValidationException()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context, userName: "weakpw");
        var env = new TestEnv();
        await env.Tokens.StorePasswordResetTokenAsync("tok-789", user.UserId, TimeSpan.FromHours(24));
        var service = CreateService(context, env);

        // No letter, so it fails policy even though it's "long enough" numerically.
        await Assert.ThrowsAsync<DomainValidationException>(
            () => service.ResetPasswordAsync("tok-789", "123456")
        );
    }

    [Theory]
    [InlineData("eightch1")] // exactly 8 chars — the boundary, and valid
    [InlineData("abcdefghij")]
    public async Task CreateUserAsync_ValidPassword_Succeeds(string password)
    {
        using var context = CreateContext();
        var service = CreateService(context);

        await service.CreateUserAsync(
            new CreateUserDto { UserName = $"valid-{password}", Password = password, Email = $"{password}@test.com" }
        );

        Assert.True(await context.Users.AnyAsync(u => u.UserName == $"valid-{password}"));
    }

    [Theory]
    [InlineData("abc1234")] // 7 chars, too short
    [InlineData("12345678")] // no letter
    [InlineData("P@ssw0rd")] // long enough and mixed, but on every breached-password list
    [InlineData("weakpwuser")] // same as the username
    [InlineData("")]
    public async Task CreateUserAsync_WeakPassword_ThrowsDomainValidationException(string password)
    {
        using var context = CreateContext();
        var service = CreateService(context);

        await Assert.ThrowsAsync<DomainValidationException>(
            () =>
                service.CreateUserAsync(
                    new CreateUserDto { UserName = "weakpwuser", Password = password, Email = "weak@test.com" }
                )
        );
    }

    [Fact]
    public async Task ConfirmEmailAsync_TooManyWrongAttempts_RevokesCode()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context, userName: "bruteforce", emailConfirmed: false);
        var env = new TestEnv();
        await env.Tokens.StoreEmailConfirmCodeAsync(user.UserId, "555555", TimeSpan.FromMinutes(30));
        var service = CreateService(context, env);

        // 5 wrong guesses should exhaust the attempt budget...
        for (var i = 0; i < 5; i++)
        {
            Assert.False(await service.ConfirmEmailAsync("bruteforce", "000000"));
        }

        // ...so even the *correct* code no longer works — it's been revoked,
        // forcing a resend instead of letting the guessing continue indefinitely.
        Assert.False(await service.ConfirmEmailAsync("bruteforce", "555555"));
    }

    [Fact]
    public void GenerateeToken_ProducesTokenContainingUserIdClaim()
    {
        using var context = CreateContext();
        var service = CreateService(context);
        var userId = Guid.NewGuid().ToString();

        var token = service.GenerateeToken(userId);

        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        var parsed = handler.ReadJwtToken(token);
        Assert.Equal(userId, parsed.Subject);
        Assert.Contains(parsed.Claims, c => c.Type == "jti");
    }

    [Fact]
    public async Task RevokeTokenAsync_IsIdempotent_AndReflectedByIsTokenRevokedAsync()
    {
        using var context = CreateContext();
        var service = CreateService(context);
        var jti = Guid.NewGuid().ToString();

        Assert.False(await service.IsTokenRevokedAsync(jti));

        await service.RevokeTokenAsync(jti, DateTime.UtcNow.AddHours(1));
        await service.RevokeTokenAsync(jti, DateTime.UtcNow.AddHours(1)); // should not throw / duplicate

        Assert.True(await service.IsTokenRevokedAsync(jti));
    }

    [Fact]
    public async Task RefreshAsync_ValidToken_RotatesAndReturnsNewPair_OldTokenNoLongerWorks()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var service = CreateService(context);

        var session = await service.IssueSessionAsync(user.UserId, 30);

        var tokens = await service.RefreshAsync(session.RefreshToken, 30);

        Assert.NotNull(tokens);
        Assert.NotEmpty(tokens.AccessToken);
        Assert.NotEqual(session.RefreshToken, tokens.RefreshToken);

        // Old refresh token was rotated away; using it again should fail.
        var reuseAttempt = await service.RefreshAsync(session.RefreshToken, 30);
        Assert.Null(reuseAttempt);
    }

    [Fact]
    public async Task RefreshAsync_UnknownToken_ReturnsNull()
    {
        using var context = CreateContext();
        var service = CreateService(context);

        var result = await service.RefreshAsync("this-token-was-never-issued", 30);

        Assert.Null(result);
    }

    [Fact]
    public async Task RevokeRefreshTokenAsync_PreventsFurtherRefresh()
    {
        using var context = CreateContext();
        var user = await SeedPasswordUserAsync(context);
        var service = CreateService(context);

        var session = await service.IssueSessionAsync(user.UserId, 30);
        await service.RevokeRefreshTokenAsync(session.RefreshToken);

        var result = await service.RefreshAsync(session.RefreshToken, 30);

        Assert.Null(result);
    }
}
