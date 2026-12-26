using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using AspNet.Security.OAuth.GitHub;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.Google;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Mini_SSO.Controllers;
using Mini_SSO.Middleware;
using Mini_SSO.Model.Entities;
using Mini_SSO.Seed;
using Mini_SSO.Services;
using Scalar.AspNetCore;
using Serilog;
using StackExchange.Redis;

const string ExternalCookieScheme = "ExternalCookie";

Log.Logger = new LoggerConfiguration()
    .MinimumLevel.Information()
    .MinimumLevel.Override("Microsoft.AspNetCore", Serilog.Events.LogEventLevel.Warning)
    .Enrich.FromLogContext()
    .WriteTo.Console()
    .CreateLogger();

var builder = WebApplication.CreateBuilder(args);
builder.Host.UseSerilog();

var isDevelopment = builder.Environment.IsDevelopment();

var jwtConfig = builder.Configuration.GetSection("Jwt");

// 金鑰在這裡就檢查：正式環境拿到佔位值／太短的金鑰直接拒絕啟動，而不是帶著
// 一把大家都知道的金鑰跑起來。只有 Development 會放行（appsettings.Development.json
// 裡的開發用金鑰）。
var jwtKeys = JwtSigningKeys.FromConfiguration(builder.Configuration, allowInsecureKey: isDevelopment);
builder.Services.AddSingleton(jwtKeys);

var googleConfig = builder.Configuration.GetSection("Authentication:Google");
var gitHubConfig = builder.Configuration.GetSection("Authentication:GitHub");

var isGoogleConfigured =
    !string.IsNullOrWhiteSpace(googleConfig["ClientId"])
    && !string.IsNullOrWhiteSpace(googleConfig["ClientSecret"]);
var isGitHubConfigured =
    !string.IsNullOrWhiteSpace(gitHubConfig["ClientId"])
    && !string.IsNullOrWhiteSpace(gitHubConfig["ClientSecret"]);

// Providers without a ClientId/ClientSecret are intentionally left unregistered:
// ASP.NET Core validates RemoteAuthenticationOptions on every request (not just on
// challenge), so registering a provider with empty credentials would 500 every request.
builder.Services.AddSingleton(
    new ExternalProviderAvailability(isGoogleConfigured, isGitHubConfigured)
);

var authBuilder = builder
    .Services.AddAuthentication(option =>
    {
        option.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
        option.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
    })
    .AddJwtBearer(option =>
    {
        option.TokenValidationParameters =
            new Microsoft.IdentityModel.Tokens.TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                ValidIssuer = jwtConfig["Issuer"],
                ValidAudience = jwtConfig["Audience"],
                IssuerSigningKey = jwtKeys.ValidationKey,
                // 只接受我們自己簽章用的那一種演算法，不讓 token 的 header 決定
                // 要用什麼演算法驗證。
                ValidAlgorithms = [jwtKeys.Algorithm],
                // 預設會多給 5 分鐘的時鐘誤差，等於每顆 token 都多活 5 分鐘。
                ClockSkew = TimeSpan.FromSeconds(30),
            };

        option.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                context.Token = context.Request.Cookies[AuthController.AccessCookieName];
                return Task.CompletedTask;
            },
            // 簽章跟效期都對，不代表這顆 token 還能用：登出、改密碼、登出全部
            // 裝置、或是所屬的登入鏈因為 refresh token 被重複使用而作廢，都要讓
            // 已經簽出去的 token 立刻失效，而不是等它自然過期。
            OnTokenValidated = async context =>
            {
                var principal = context.Principal;
                var jti = principal?.FindFirstValue(JwtRegisteredClaimNames.Jti);
                var userId = principal is null ? null : AuthController.GetUserId(principal);

                if (
                    string.IsNullOrEmpty(jti)
                    || userId is null
                    || !long.TryParse(
                        principal!.FindFirstValue(JwtRegisteredClaimNames.Iat),
                        out var issuedAt
                    )
                )
                {
                    context.Fail("Token is missing required claims (sub/jti/iat).");
                    return;
                }

                var authService =
                    context.HttpContext.RequestServices.GetRequiredService<AuthService>();
                if (
                    await authService.IsAccessTokenRejectedAsync(
                        jti,
                        userId.Value,
                        AuthController.GetSessionId(principal!),
                        issuedAt
                    )
                )
                {
                    context.Fail("Token has been revoked.");
                }
            },
        };
    })
    // Temporary sign-in scheme used only to carry the external provider's claims
    // from the callback into our controller, where we mint our own JWT and discard it.
    .AddCookie(
        ExternalCookieScheme,
        option =>
        {
            option.Cookie.Name = "external_sso";
            option.Cookie.HttpOnly = true;
            option.Cookie.SameSite = SameSiteMode.Lax;
            option.ExpireTimeSpan = TimeSpan.FromMinutes(10);
        }
    );

if (isGoogleConfigured)
{
    authBuilder.AddGoogle(
        "Google",
        option =>
        {
            option.SignInScheme = ExternalCookieScheme;
            option.ClientId = googleConfig["ClientId"]!;
            option.ClientSecret = googleConfig["ClientSecret"]!;
            option.CallbackPath = "/signin-google";
            option.SaveTokens = false;

            // 我們是直接拿 provider 給的 email 去對既有帳號（見
            // AuthService.ExternalLoginAsync），所以只能相信 provider 驗證過的
            // email——沒驗證過的就當作沒給，後面會以「缺少 email」拒絕登入。
            option.Events.OnCreatingTicket = context =>
            {
                var verified =
                    IsJsonTrue(context.User, "email_verified")
                    || IsJsonTrue(context.User, "verified_email");

                if (!verified && context.Identity is { } identity)
                {
                    foreach (var claim in identity.FindAll(ClaimTypes.Email).ToList())
                    {
                        identity.RemoveClaim(claim);
                    }
                }

                return Task.CompletedTask;
            };
        }
    );
}

if (isGitHubConfigured)
{
    authBuilder.AddGitHub(
        "GitHub",
        option =>
        {
            option.SignInScheme = ExternalCookieScheme;
            option.ClientId = gitHubConfig["ClientId"]!;
            option.ClientSecret = gitHubConfig["ClientSecret"]!;
            option.CallbackPath = "/signin-github";
            option.SaveTokens = false;
            option.Scope.Add("user:email");

            // 一律以 /user/emails 裡「primary 而且 verified」的那個信箱為準，不管
            // handler 自己已經塞了什麼 email claim 進來：這個套件在觸發這個事件
            // 之前，就會先用 /user 的公開信箱、或 /user/emails 的 primary（不檢查
            // verified）填好 email。原本「已經有 email 就直接 return」的寫法，會讓
            // 下面這段 verified 檢查實際上永遠跑不到。
            option.Events.OnCreatingTicket = async context =>
            {
                if (context.Identity is not { } identity)
                    return;

                foreach (var claim in identity.FindAll(ClaimTypes.Email).ToList())
                {
                    identity.RemoveClaim(claim);
                }

                using var request = new HttpRequestMessage(
                    HttpMethod.Get,
                    "https://api.github.com/user/emails"
                );
                request.Headers.Authorization = new AuthenticationHeaderValue(
                    "Bearer",
                    context.AccessToken
                );
                request.Headers.Accept.Add(
                    new MediaTypeWithQualityHeaderValue("application/vnd.github+json")
                );
                request.Headers.UserAgent.Add(new ProductInfoHeaderValue("Mini-SSO", "1.0"));

                using var response = await context.Backchannel.SendAsync(
                    request,
                    HttpCompletionOption.ResponseHeadersRead,
                    context.HttpContext.RequestAborted
                );
                if (!response.IsSuccessStatusCode)
                    return;

                using var payload = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                foreach (var entry in payload.RootElement.EnumerateArray())
                {
                    if (
                        entry.TryGetProperty("primary", out var primary)
                        && primary.GetBoolean()
                        && entry.TryGetProperty("verified", out var verified)
                        && verified.GetBoolean()
                        && entry.TryGetProperty("email", out var email)
                    )
                    {
                        if (email.GetString() is { Length: > 0 } address)
                        {
                            identity.AddClaim(new Claim(ClaimTypes.Email, address));
                        }
                        break;
                    }
                }
            };
        }
    );
}

builder.Services.AddDbContext<AuthContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection"))
);

// 撤銷資訊、refresh token、驗證碼、登入失敗計數都存 Redis（見 TokenStore），靠 TTL
// 自動過期，不需要額外的背景清理工作。直接用 StackExchange.Redis 而不是
// IDistributedCache，是因為需要後者沒有的原子操作（讀了就刪、計數器）。
builder.Services.AddSingleton<IConnectionMultiplexer>(_ =>
{
    var redisOptions = ConfigurationOptions.Parse(
        builder.Configuration["Redis:ConnectionString"] ?? "localhost:6379"
    );
    // Redis 還沒起來時不要讓整個服務啟動失敗，連上之後會自動恢復。
    redisOptions.AbortOnConnectFail = false;
    return ConnectionMultiplexer.Connect(redisOptions);
});
builder.Services.AddSingleton<IKeyValueStore, RedisKeyValueStore>();
builder.Services.AddSingleton<TokenStore>();

builder.Services.AddHttpClient();
builder.Services.AddSingleton<EmailQueue>();
builder.Services.AddScoped<EmailService>();
builder.Services.AddHostedService<EmailSenderWorker>();

builder.Services.AddHealthChecks().AddDbContextCheck<AuthContext>();

builder.Services.AddExceptionHandler<GlobalExceptionHandler>();
builder.Services.AddProblemDetails();

// CSRF: 用 Common/Filters/ApiAntiforgeryAttribute 做簡易雙提交 Cookie 驗證
// （cookie 值跟 header 值直接比對是否相等），沒有用 ASP.NET Core 內建的
// IAntiforgery——理由見該檔案的註解。

builder.Services.AddScoped<AuthService>();

const string FrontendCorsPolicy = "Frontend";
var allowedOrigins = (builder.Configuration["Cors:AllowedOrigins"] ?? string.Empty)
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

builder.Services.AddCors(options =>
{
    options.AddPolicy(
        FrontendCorsPolicy,
        policy =>
        {
            if (allowedOrigins.Length > 0)
            {
                // AllowCredentials is required so the browser will send/receive the
                // HttpOnly JWT cookie; it cannot be combined with AllowAnyOrigin.
                policy.WithOrigins(allowedOrigins).AllowAnyHeader().AllowAnyMethod().AllowCredentials();
            }
        }
    );
});

builder.Services.AddControllers();
builder.Services.AddAuthorization();

// 全站流量保護（跟登入端點專屬的 IP 鎖定是不同層次）：依來源 IP 分桶，
// 每 10 秒最多 30 個請求，可以短暫爆發到 50 個。涵蓋所有沒有另外做鎖定
// 邏輯的端點（例如 /create、/valid/username）。
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(httpContext =>
    {
        var ip = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter(
            ip,
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 30,
                Window = TimeSpan.FromSeconds(10),
                QueueLimit = 0,
            }
        );
    });

    options.OnRejected = async (context, cancellationToken) =>
    {
        context.HttpContext.Response.Headers.RetryAfter = "10";
        context.HttpContext.Response.ContentType = "application/problem+json";
        await context.HttpContext.Response.WriteAsJsonAsync(
            new
            {
                title = "Too Many Requests",
                status = StatusCodes.Status429TooManyRequests,
                detail = "請求過於頻繁，請稍後再試。",
            },
            cancellationToken: cancellationToken
        );
    };

    // 會寄信的端點（/create、/resend-confirmation、/forgot-password）：同一個 IP
    // 10 分鐘內合計 3 次。這層只擋「同一個來源狂打」；「很多來源一起轟炸同一個
    // 信箱」是由 TokenStore.TryAcquireEmailSlotAsync 以收件信箱為單位另外擋的。
    options.AddPolicy(
        "email",
        httpContext =>
            RateLimitPartition.GetFixedWindowLimiter(
                httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 3,
                    Window = TimeSpan.FromMinutes(10),
                    QueueLimit = 0,
                }
            )
    );

    // 「這個帳號名稱有沒有人用」這類查詢：註冊表單邊打邊查夠用，拿來大量枚舉
    // 帳號則慢到不划算。
    options.AddPolicy(
        "lookup",
        httpContext =>
            RateLimitPartition.GetFixedWindowLimiter(
                httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 30,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                }
            )
    );
});

builder.Services.AddOpenApi();

var app = builder.Build();

// 必須放在最前面：讓 nginx 轉發過來的 X-Forwarded-For / X-Forwarded-Proto
// 覆寫 Request.Scheme 與 Connection.RemoteIpAddress，否則登入鎖定、限流都會算在
// nginx 的 IP 上。
var forwardedHeadersOptions = new ForwardedHeadersOptions
{
    ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
    // nginx.conf 會把 X-Forwarded-For「覆寫」成它判斷出來的真實來源 IP（單一值），
    // 所以這裡只取一層。真實 IP 的判斷（要相信哪一層代理送來的 header）集中在
    // nginx 做，這裡不重複。
    ForwardLimit = 1,
};
// api 容器不會直接對外開 port（見 docker-compose.yml），只有 nginx 進得來，
// 所以這裡可以放心信任任何來源的 X-Forwarded-* header，不用另外設定
// KnownProxies/KnownNetworks 白名單。
forwardedHeadersOptions.KnownNetworks.Clear();
forwardedHeadersOptions.KnownProxies.Clear();
app.UseForwardedHeaders(forwardedHeadersOptions);

// 安全標頭。兩個重點：
// 1. 放在管線最前面，這樣 401（未登入）、429（限流）、CORS preflight 這些在後面
//    的 middleware 就直接結束的回應也會帶到。
// 2. 用 OnStarting 在「回應真正開始送出」的那一刻才寫入——例外處理會先把整個
//    回應（包含已經設好的 header）清掉再重寫，直接在這裡 Append 的話，所有錯誤
//    回應都會漏掉。
app.Use(
    (context, next) =>
    {
        context.Response.OnStarting(() =>
        {
            var isScalarPath =
                context.Request.Path.StartsWithSegments("/scalar")
                || context.Request.Path.StartsWithSegments("/openapi");

            var headers = context.Response.Headers;

            headers["Cross-Origin-Embedder-Policy"] = "require-corp";
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            headers["Cross-Origin-Resource-Policy"] = "same-origin";
            headers["X-Content-Type-Options"] = "nosniff";
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()";

            headers["Content-Security-Policy"] = isScalarPath
                ? "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
                : "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

            // 告訴瀏覽器之後一年內這個網域只走 HTTPS。只在真的是 HTTPS 的回應上
            // 送（規範本來就要求瀏覽器忽略 HTTP 回應上的這個 header）。
            if (!isDevelopment && context.Request.IsHttps)
            {
                headers["Strict-Transport-Security"] = "max-age=31536000";
            }

            headers.Remove("Server");
            headers.Remove("X-Powered-By");

            return Task.CompletedTask;
        });

        return next();
    }
);

app.UseSerilogRequestLogging();

// 例外處理要包住後面所有 middleware（包含驗證），才不會有例外漏出去變成
// 沒有格式的 500。
app.UseExceptionHandler();
app.UseHttpsRedirection();
app.UseCors(FrontendCorsPolicy);
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

// API 文件預設只在本機開發時開放：它把所有端點、參數格式整理好攤在網路上，
// 對外服務沒有理由讓不認識的人看。需要在其他環境打開時設 OpenApi:Enabled=true。
if (builder.Configuration.GetValue<bool?>("OpenApi:Enabled") ?? isDevelopment)
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

app.MapControllers();
app.MapHealthChecks("/healthz");

// RS256 模式才有：其他服務從這裡拿公鑰驗證 token，不需要持有任何密鑰。
if (jwtKeys.PublicJwk is { } publicJwk)
{
    app.MapGet(
        "/.well-known/jwks.json",
        () =>
            Results.Json(
                new
                {
                    keys = new[]
                    {
                        new
                        {
                            kty = publicJwk.Kty,
                            use = publicJwk.Use,
                            alg = publicJwk.Alg,
                            kid = publicJwk.Kid,
                            n = publicJwk.N,
                            e = publicJwk.E,
                        },
                    },
                }
            )
    );
}

if (string.IsNullOrWhiteSpace(app.Configuration.GetConnectionString("DefaultConnection")))
{
    throw new InvalidOperationException(
        "ConnectionStrings:DefaultConnection 未設定。本機開發請用 user-secrets，"
            + "部署請用環境變數 ConnectionStrings__DefaultConnection。"
    );
}

using (var scope = app.Services.CreateScope())
{
    var context = scope.ServiceProvider.GetRequiredService<AuthContext>();
    // 非關聯式的 provider 只有整合測試會用到（EF InMemory，沒有 migration 的概念）。
    if (context.Database.IsRelational())
    {
        await context.Database.MigrateAsync();
    }
    else
    {
        await context.Database.EnsureCreatedAsync();
    }
    await SeedUser.SeedUserAsync(context, app.Configuration, app.Environment);
}

try
{
    Log.Information("Starting Mini-SSO");
    await app.RunAsync();
}
catch (IOException ex) when (IsAddressInUse(ex))
{
    Log.Fatal(
        "啟動失敗：設定的 Port 已經被其他程式占用，請更換 Port 號後再試一次。"
            + "可透過環境變數 ASPNETCORE_HTTP_PORTS（或 ASPNETCORE_URLS / --urls）指定其他 Port。"
            + "原始錯誤：{Message}",
        ex.Message
    );
    Environment.Exit(1);
}
catch (Exception ex)
{
    Log.Fatal(ex, "Mini-SSO 因未預期的例外而終止");
    throw;
}
finally
{
    Log.CloseAndFlush();
}

static bool IsAddressInUse(Exception? ex)
{
    while (ex is not null)
    {
        if (ex is Microsoft.AspNetCore.Connections.AddressInUseException)
            return true;
        ex = ex.InnerException;
    }
    return false;
}

static bool IsJsonTrue(JsonElement element, string propertyName) =>
    element.ValueKind == JsonValueKind.Object
    && element.TryGetProperty(propertyName, out var value)
    && (
        value.ValueKind == JsonValueKind.True
        || (
            value.ValueKind == JsonValueKind.String
            && bool.TryParse(value.GetString(), out var parsed)
            && parsed
        )
    );

public record ExternalProviderAvailability(bool Google, bool GitHub)
{
    public bool IsEnabled(string providerName) =>
        providerName switch
        {
            "Google" => Google,
            "GitHub" => GitHub,
            _ => false,
        };
}

// 讓整合測試（WebApplicationFactory<Program>）參考得到這個進入點。
public partial class Program;
