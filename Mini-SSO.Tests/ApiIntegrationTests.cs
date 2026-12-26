using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Mini_SSO.Model.Entities;
using Mini_SSO.Services;
using StackExchange.Redis;

namespace Mini_SSO.Tests;

/// <summary>
/// 把整個服務（Program.cs 的真實管線）跑在測試主機上，只把 SQL Server 換成 EF
/// InMemory、Redis 換成記憶體替身。刻意用 Production 環境：要驗證的正是「正式
/// 環境」的行為——cookie 一律 Secure、API 文件關閉、金鑰檢查生效。
/// </summary>
public sealed class ApiFactory : WebApplicationFactory<Program>
{
    public const string FrontendOrigin = "https://app.example.test";
    public const string CookieDomain = ".example.test";

    private readonly TestClock clock = new();
    private readonly string databaseName = Guid.NewGuid().ToString();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Production");
        builder.UseSetting("Jwt:Key", "integration-test-signing-key-0123456789abcdef");
        builder.UseSetting("Jwt:Issuer", "test-issuer");
        builder.UseSetting("Jwt:Audience", "test-audience");
        builder.UseSetting("ConnectionStrings:DefaultConnection", "replaced-by-in-memory-provider");
        builder.UseSetting("Cookie:Domain", CookieDomain);
        builder.UseSetting("Cors:AllowedOrigins", FrontendOrigin);

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<DbContextOptions<AuthContext>>();
            services.RemoveAll<IDbContextOptionsConfiguration<AuthContext>>();
            services.AddDbContext<AuthContext>(options => options.UseInMemoryDatabase(databaseName));

            var store = new InMemoryKeyValueStore(clock);
            services.RemoveAll<IConnectionMultiplexer>();
            services.RemoveAll<IKeyValueStore>();
            services.RemoveAll<TokenStore>();
            services.AddSingleton<IKeyValueStore>(store);
            services.AddSingleton(new TokenStore(store, clock));
        });
    }

    public async Task SeedUserAsync(string userName, string password)
    {
        using var scope = Services.CreateScope();
        var context = scope.ServiceProvider.GetRequiredService<AuthContext>();
        context.Users.Add(
            new Users
            {
                UserName = userName,
                Email = $"{userName}@example.test",
                PasswordHash = new PasswordHasher<Users>().HashPassword(null!, password),
                EmailConfirmed = true,
            }
        );
        await context.SaveChangesAsync();
    }
}

public sealed class ApiIntegrationTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private const string Password = "Tr1cky-Horse-42";

    // 每個測試用自己的來源 IP：限流跟 IP 層的登入鎖定都是依 IP 分桶，不這樣做
    // 測試之間會互相吃掉對方的額度。nginx 在正式環境做的就是同一件事——把判斷好
    // 的真實 IP 放在 X-Forwarded-For 傳給後端。
    private static int nextIp;

    /// <summary>不自動處理 cookie 的 client：測試要自己看 Set-Cookie、自己決定帶哪些 cookie。</summary>
    private sealed class Browser(HttpClient client, string ip)
    {
        public Dictionary<string, string> Cookies { get; } = [];

        public async Task<HttpResponseMessage> SendAsync(
            HttpMethod method,
            string path,
            object? body = null,
            bool csrf = true,
            string? origin = null
        )
        {
            using var request = new HttpRequestMessage(method, path);
            request.Headers.Add("X-Forwarded-For", ip);
            if (origin is not null)
            {
                request.Headers.Add("Origin", origin);
            }

            if (csrf && method != HttpMethod.Get)
            {
                if (!Cookies.ContainsKey("XSRF-TOKEN"))
                {
                    (await SendAsync(HttpMethod.Get, "/api/auth/csrf")).EnsureSuccessStatusCode();
                }
                request.Headers.Add("X-CSRF-TOKEN", Cookies["XSRF-TOKEN"]);
            }

            if (Cookies.Count > 0)
            {
                request.Headers.Add("Cookie", string.Join("; ", Cookies.Select(c => $"{c.Key}={c.Value}")));
            }

            if (body is not null)
            {
                request.Content = JsonContent.Create(body);
            }

            var response = await client.SendAsync(request);

            // 模擬瀏覽器：照 Set-Cookie 更新（過期的就是刪除）。
            foreach (var header in SetCookies(response))
            {
                var pair = header.Split(';')[0];
                var name = pair[..pair.IndexOf('=')];
                var value = pair[(pair.IndexOf('=') + 1)..];
                if (value.Length == 0 || header.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase))
                {
                    Cookies.Remove(name);
                }
                else
                {
                    Cookies[name] = value;
                }
            }

            return response;
        }
    }

    private Browser NewBrowser() =>
        new(
            factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false, AllowAutoRedirect = false }),
            $"203.0.113.{Interlocked.Increment(ref nextIp)}"
        );

    private static IEnumerable<string> SetCookies(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var values) ? values : [];

    private static string SetCookieFor(HttpResponseMessage response, string name) =>
        Assert.Single(SetCookies(response), c => c.StartsWith(name + "=", StringComparison.Ordinal));

    private async Task<(Browser Browser, HttpResponseMessage LoginResponse)> LoginAsync(string userName)
    {
        var browser = NewBrowser();
        var response = await browser.SendAsync(HttpMethod.Post, "/api/auth", new { userName, password = Password });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (browser, response);
    }

    private async Task<string> NewUserAsync()
    {
        var userName = "user" + Guid.NewGuid().ToString("N")[..12];
        await factory.SeedUserAsync(userName, Password);
        return userName;
    }

    [Fact]
    public async Task Login_SetsAccessCookieOnParentDomain_ButRefreshCookieHostOnly_BothSecure()
    {
        var (_, response) = await LoginAsync(await NewUserAsync());

        var access = SetCookieFor(response, "token");
        Assert.Contains($"domain={ApiFactory.CookieDomain}", access, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", access, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", access, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", access, StringComparison.OrdinalIgnoreCase);

        var refresh = SetCookieFor(response, "sso_refresh");
        // refresh token 不能送到父網域下的其他子站。
        Assert.DoesNotContain("domain=", refresh, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/api/auth", refresh, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", refresh, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", refresh, StringComparison.OrdinalIgnoreCase);

        // 舊名稱的 refresh cookie 不再發出。
        Assert.DoesNotContain(SetCookies(response), c => c.StartsWith("refresh_token=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Login_WithLegacyRefreshCookiePresent_ClearsIt()
    {
        var userName = await NewUserAsync();
        var browser = NewBrowser();
        browser.Cookies["refresh_token"] = "left-over-from-the-old-version";

        var response = await browser.SendAsync(HttpMethod.Post, "/api/auth", new { userName, password = Password });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var cleared = SetCookieFor(response, "refresh_token");
        Assert.Contains("expires=Thu, 01 Jan 1970", cleared, StringComparison.OrdinalIgnoreCase);
        Assert.Contains($"domain={ApiFactory.CookieDomain}", cleared, StringComparison.OrdinalIgnoreCase);
        Assert.False(browser.Cookies.ContainsKey("refresh_token"));
    }

    [Fact]
    public async Task RefreshCookie_CanBeSharedWithParentDomain_WhenConfigured()
    {
        // 各個前端把 /api/auth 反向代理到自己網域底下的部署：refresh cookie 要共用
        // 父網域，否則換一個前端之後就沒辦法自動續期。
        var userName = await NewUserAsync();
        using var shared = factory.WithWebHostBuilder(builder =>
            builder.UseSetting("Cookie:RefreshDomain", ApiFactory.CookieDomain)
        );
        var browser = new Browser(
            shared.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false, AllowAutoRedirect = false }),
            $"203.0.113.{Interlocked.Increment(ref nextIp)}"
        );
        // 瀏覽器裡還留著改設定之前發的那顆（沒有 Domain）。
        browser.Cookies["sso_refresh"] = "issued-before-the-setting-changed";

        var response = await browser.SendAsync(HttpMethod.Post, "/api/auth", new { userName, password = Password });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var refreshCookies = SetCookies(response).Where(c => c.StartsWith("sso_refresh=", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, refreshCookies.Count);

        // 先清掉舊的那種（沒有 Domain）……
        Assert.StartsWith("sso_refresh=;", refreshCookies[0]);
        Assert.DoesNotContain("domain=", refreshCookies[0], StringComparison.OrdinalIgnoreCase);
        Assert.Contains("expires=Thu, 01 Jan 1970", refreshCookies[0], StringComparison.OrdinalIgnoreCase);

        // ……再發共用父網域的新的。順序不能反，瀏覽器是照順序處理的。
        Assert.Contains($"domain={ApiFactory.CookieDomain}", refreshCookies[1], StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/api/auth", refreshCookies[1], StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", refreshCookies[1], StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", refreshCookies[1], StringComparison.OrdinalIgnoreCase);

        // 換發、登出都照常運作，登出會把兩種都清掉。
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(HttpMethod.Post, "/api/auth/refresh")).StatusCode);
        var logout = await browser.SendAsync(HttpMethod.Post, "/api/auth/logout");
        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        var cleared = SetCookies(logout).Where(c => c.StartsWith("sso_refresh=;", StringComparison.Ordinal)).ToList();
        Assert.Contains(cleared, c => c.Contains($"domain={ApiFactory.CookieDomain}", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(cleared, c => !c.Contains("domain=", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Me_WorksAfterLogin_AndRefreshRotatesTheRefreshToken()
    {
        var userName = await NewUserAsync();
        var (browser, _) = await LoginAsync(userName);

        var me = await browser.SendAsync(HttpMethod.Get, "/api/auth/me");
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        Assert.Contains(userName, await me.Content.ReadAsStringAsync());

        var oldRefresh = browser.Cookies["sso_refresh"];
        var refreshed = await browser.SendAsync(HttpMethod.Post, "/api/auth/refresh");
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        Assert.NotEqual(oldRefresh, browser.Cookies["sso_refresh"]);
        Assert.Equal(HttpStatusCode.OK, (await browser.SendAsync(HttpMethod.Get, "/api/auth/me")).StatusCode);

        // 換掉的那顆不能再用。
        var replay = NewBrowser();
        replay.Cookies["sso_refresh"] = oldRefresh;
        Assert.Equal(HttpStatusCode.Unauthorized, (await replay.SendAsync(HttpMethod.Post, "/api/auth/refresh")).StatusCode);
    }

    [Fact]
    public async Task Logout_WithExpiredAccessToken_StillRevokesTheSession()
    {
        var (browser, _) = await LoginAsync(await NewUserAsync());
        var accessToken = browser.Cookies["token"];
        var refreshToken = browser.Cookies["sso_refresh"];

        // access token 過期後瀏覽器只剩 refresh cookie 的情況。
        browser.Cookies.Remove("token");
        var logout = await browser.SendAsync(HttpMethod.Post, "/api/auth/logout");
        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        Assert.False(browser.Cookies.ContainsKey("sso_refresh"));

        // 被複製走的 token 都不能再用——不是只有清掉 cookie。
        var thief = NewBrowser();
        thief.Cookies["token"] = accessToken;
        thief.Cookies["sso_refresh"] = refreshToken;
        Assert.Equal(HttpStatusCode.Unauthorized, (await thief.SendAsync(HttpMethod.Get, "/api/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await thief.SendAsync(HttpMethod.Post, "/api/auth/refresh")).StatusCode);
    }

    [Fact]
    public async Task Logout_WithNoSessionAtAll_StillReturnsOk()
    {
        var response = await NewBrowser().SendAsync(HttpMethod.Post, "/api/auth/logout");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task LogoutAll_KicksOutEveryOtherDevice()
    {
        var userName = await NewUserAsync();
        var (laptop, _) = await LoginAsync(userName);
        var (phone, _) = await LoginAsync(userName);

        Assert.Equal(HttpStatusCode.OK, (await laptop.SendAsync(HttpMethod.Post, "/api/auth/logout-all")).StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.SendAsync(HttpMethod.Get, "/api/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.SendAsync(HttpMethod.Post, "/api/auth/refresh")).StatusCode);
    }

    [Fact]
    public async Task Login_FiveWrongPasswords_LocksTheAccount_WithRetryAfter()
    {
        var userName = await NewUserAsync();
        var browser = NewBrowser();

        for (var i = 0; i < 5; i++)
        {
            var wrong = await browser.SendAsync(HttpMethod.Post, "/api/auth", new { userName, password = "not-the-password" });
            Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        }

        // 換一個 IP、而且密碼是對的，一樣被擋。
        var locked = await NewBrowser().SendAsync(HttpMethod.Post, "/api/auth", new { userName, password = Password });
        Assert.Equal(HttpStatusCode.TooManyRequests, locked.StatusCode);
        Assert.True(locked.Headers.Contains("Retry-After"));
    }

    [Fact]
    public async Task StateChangingEndpoints_RejectRequestsWithoutCsrfToken()
    {
        var userName = await NewUserAsync();
        var response = await NewBrowser().SendAsync(
            HttpMethod.Post,
            "/api/auth",
            new { userName, password = Password },
            csrf: false
        );

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.DoesNotContain(SetCookies(response), c => c.StartsWith("token=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Create_IsRateLimitedPerIp_BecauseItSendsEmail()
    {
        var browser = NewBrowser();

        for (var i = 0; i < 3; i++)
        {
            var name = "reg" + Guid.NewGuid().ToString("N")[..10];
            var ok = await browser.SendAsync(
                HttpMethod.Post,
                "/api/auth/create",
                new { userName = name, password = Password, email = $"{name}@example.test" }
            );
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }

        var fourth = await browser.SendAsync(
            HttpMethod.Post,
            "/api/auth/create",
            new { userName = "one-too-many", password = Password, email = "one-too-many@example.test" }
        );
        Assert.Equal(HttpStatusCode.TooManyRequests, fourth.StatusCode);
    }

    [Fact]
    public async Task Create_RejectsMalformedInput_BeforeItReachesTheDatabase()
    {
        var browser = NewBrowser();

        var badEmail = await browser.SendAsync(
            HttpMethod.Post,
            "/api/auth/create",
            new { userName = "someone", password = Password, email = "not-an-email" }
        );
        Assert.Equal(HttpStatusCode.BadRequest, badEmail.StatusCode);

        var hugeName = await browser.SendAsync(
            HttpMethod.Post,
            "/api/auth/create",
            new { userName = new string('a', 500), password = Password, email = "ok@example.test" }
        );
        Assert.Equal(HttpStatusCode.BadRequest, hugeName.StatusCode);
    }

    [Theory]
    [InlineData("/api/auth/me", HttpStatusCode.Unauthorized)] // 驗證階段就結束的回應
    [InlineData("/healthz", HttpStatusCode.OK)]
    public async Task SecurityHeaders_ArePresentEvenOnShortCircuitedResponses(string path, HttpStatusCode expected)
    {
        var response = await NewBrowser().SendAsync(HttpMethod.Get, path);

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Contains("frame-ancestors 'none'", Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
    }

    [Fact]
    public async Task SecurityAndCorsHeaders_SurviveTheExceptionHandler()
    {
        // 密碼錯誤是走例外處理回 400 的——例外處理會先把回應清空再重寫，
        // 安全標頭跟 CORS 標頭都要在那之後還在（前端要讀得到錯誤內容）。
        var userName = await NewUserAsync();
        var response = await NewBrowser().SendAsync(
            HttpMethod.Post,
            "/api/auth",
            new { userName, password = "not-the-password" },
            origin: ApiFactory.FrontendOrigin
        );

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal(ApiFactory.FrontendOrigin, Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
        Assert.Equal("true", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Credentials")));
    }

    [Theory]
    [InlineData("/scalar/v1")]
    [InlineData("/openapi/v1.json")]
    [InlineData("/.well-known/jwks.json")] // HS256 模式沒有公鑰可以公開
    public async Task ApiDocs_AndJwks_AreNotExposedInProductionByDefault(string path)
    {
        var response = await NewBrowser().SendAsync(HttpMethod.Get, path);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Hsts_IsSentOnlyOverHttps()
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        using var overHttps = new HttpRequestMessage(HttpMethod.Get, "/healthz");
        overHttps.Headers.Add("X-Forwarded-Proto", "https");
        overHttps.Headers.Add("X-Forwarded-For", "203.0.113.250");
        Assert.True((await client.SendAsync(overHttps)).Headers.Contains("Strict-Transport-Security"));

        using var overHttp = new HttpRequestMessage(HttpMethod.Get, "/healthz");
        overHttp.Headers.Add("X-Forwarded-For", "203.0.113.251");
        Assert.False((await client.SendAsync(overHttp)).Headers.Contains("Strict-Transport-Security"));
    }
}
