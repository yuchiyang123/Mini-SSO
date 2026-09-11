using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Mini_SSO.Common.Enums;
using Mini_SSO.Common.Exceptions;
using Mini_SSO.Model.Dtos;
using Mini_SSO.Model.Entities;
using Mini_SSO.Services;

namespace Mini_SSO.Tests;

public class AuthServiceTests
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

    // In-memory stand-in for Redis so these stay unit tests (no real Redis needed).
    private static TokenStore CreateTokenStore() =>
        new(new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));

    // Email:Resend:ApiKey is left unset in CreateConfig(), so SendEmailConfirmationAsync
    // logs a warning and returns early — no real HTTP call, safe for unit tests.
    private static EmailService CreateEmailService() =>
        new(new HttpClient(), CreateConfig(), NullLogger<EmailService>.Instance);

    private static AuthService CreateService(AuthContext context) =>
        new(context, CreateConfig(), CreateTokenStore(), CreateEmailService());

    // Overload for tests that need to reach into Redis (via the same TokenStore
    // instance) between two AuthService calls — e.g. store a reset token directly,
    // then exercise ActivatePasswordResetTokenAsync/ResetPasswordAsync against it,
    // without needing ForgotPasswordAsync to hand the token back (it deliberately
    // doesn't — the token only ever leaves the server inside the emailed link).
    private static AuthService CreateService(AuthContext context, TokenStore tokenStore) =>
        new(context, CreateConfig(), tokenStore, CreateEmailService());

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

        await Assert.ThrowsAsync<DomainValidationException>(
            () => service.LoginAsync("admin", "admin123", "9.9.9.9")
        );

        var attempt = await context.LoginAttempts.SingleAsync(a => a.IpAddress == "9.9.9.9");
        Assert.Equal(0, attempt.FailedCount);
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
    public async Task LoginAsync_DifferentIps_DoNotShareLockout()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        var service = CreateService(context);

        for (var i = 0; i < 5; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync("admin", "wrong-password", "1.1.1.1")
            );
        }

        // A different IP should be unaffected by 1.1.1.1's lockout.
        var result = await service.LoginAsync("admin", "admin123", "2.2.2.2");
        Assert.True(result);
    }

    [Fact]
    public async Task LoginAsync_SuccessResetsFailedCount()
    {
        using var context = CreateContext();
        await SeedPasswordUserAsync(context);
        var service = CreateService(context);
        const string ip = "3.3.3.3";

        for (var i = 0; i < 3; i++)
        {
            await Assert.ThrowsAsync<DomainValidationException>(
                () => service.LoginAsync("admin", "wrong-password", ip)
            );
        }

        await service.LoginAsync("admin", "admin123", ip);

        var attempt = await context.LoginAttempts.SingleAsync(a => a.IpAddress == ip);
        Assert.Equal(0, attempt.FailedCount);
        Assert.Null(attempt.LockedUntil);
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
                Password = "P@ssw0rd",
                Email = "newbie@test.com",
            }
        );

        var user = await context.Users.SingleAsync(u => u.UserName == "newbie");
        Assert.NotNull(user.PasswordHash);
        Assert.NotEqual("P@ssw0rd", user.PasswordHash);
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
                Password = "P@ssw0rd",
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
        var tokenStore = CreateTokenStore();
        await tokenStore.StorePasswordResetTokenAsync("tok-123", user.UserId, TimeSpan.FromHours(24));
        var service = CreateService(context, tokenStore);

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
        var tokenStore = CreateTokenStore();
        await tokenStore.StorePasswordResetTokenAsync("tok-456", user.UserId, TimeSpan.FromHours(24));
        var service = CreateService(context, tokenStore);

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
        var tokenStore = CreateTokenStore();
        await tokenStore.StorePasswordResetTokenAsync("tok-789", user.UserId, TimeSpan.FromHours(24));
        var service = CreateService(context, tokenStore);

        // No letter, so it fails policy even though it's "long enough" numerically.
        await Assert.ThrowsAsync<DomainValidationException>(
            () => service.ResetPasswordAsync("tok-789", "123456")
        );
    }

    [Theory]
    [InlineData("short1")] // < 6 chars would fail length, this is exactly the boundary and valid
    [InlineData("abcdef")]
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
    [InlineData("abc12")] // 5 chars, too short
    [InlineData("123456")] // no letter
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
        var tokenStore = CreateTokenStore();
        await tokenStore.StoreEmailConfirmCodeAsync(user.UserId, "555555", TimeSpan.FromMinutes(30));
        var service = CreateService(context, tokenStore);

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

        var refreshToken = await service.GenerateRefreshTokenAsync(user.UserId, 30);

        var tokens = await service.RefreshAsync(refreshToken, 30);

        Assert.NotNull(tokens);
        Assert.NotEmpty(tokens.AccessToken);
        Assert.NotEqual(refreshToken, tokens.RefreshToken);

        // Old refresh token was rotated away; using it again should fail.
        var reuseAttempt = await service.RefreshAsync(refreshToken, 30);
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

        var refreshToken = await service.GenerateRefreshTokenAsync(user.UserId, 30);
        await service.RevokeRefreshTokenAsync(refreshToken);

        var result = await service.RefreshAsync(refreshToken, 30);

        Assert.Null(result);
    }
}
