# Mini-SSO

輕量級的 SSO（Single Sign-On）驗證後端服務。提供帳號密碼登入，並整合 Google / GitHub 第三方登入，簽發統一的 JWT（以 HttpOnly Cookie 保存），供其他服務驗證使用者身分。

## 功能

- 帳號密碼註冊 / 登入 / 登出（JWT 存放於 HttpOnly Cookie）
- Google OAuth 登入
- GitHub OAuth 登入
- 同一個 Email 的帳密帳號與第三方登入帳號會自動綁定，不會產生重複使用者
- 尚未設定金鑰的第三方登入會回傳 `503`，不會讓整個服務掛掉
- 登入端點防暴力破解（兩層）：同一個帳號連續失敗 5 次鎖 10 分鐘（不管從哪個 IP 來）；同一個 IP 在 10 分鐘內失敗 20 次也鎖 10 分鐘
- 全站流量保護：所有端點依來源 IP 做流量限制（應用層 + nginx 層各一道）
- CSRF 防護（雙提交 Cookie 模式），涵蓋所有會改變狀態的 POST 端點
- JWT 撤銷機制（存 Redis）：登出會讓那個 token 真的失效，不是只清 Cookie；重設密碼、`POST /api/auth/logout-all` 會讓該帳號所有裝置上的登入一起失效
- Refresh token（存 Redis，只存雜湊）：access token 過期後不用重新登入，`POST /api/auth/refresh` 換一組新的，每次使用都會 rotate；已換掉的 token 再被拿來用會讓整條登入鏈作廢；一次登入最長維持 `Jwt:RefreshAbsoluteDays` 天（預設 180）
- `GET /api/auth/me` 取得目前登入者資訊
- `GET /healthz` 健康檢查（含資料庫連線檢查），供 Docker/K8s 等 orchestrator 使用
- 初始帳號（seed）預設不建立，要明確開啟並提供符合密碼政策的密碼；程式裡沒有寫死的帳密
- 密碼政策：8～128 碼、至少一個英文字母、擋掉常見密碼與「跟帳號相同」
- 寄信保護：會寄信的端點（註冊、重寄驗證碼、忘記密碼）同一 IP 10 分鐘 3 次；同一個收件信箱 60 秒一封、一小時最多 5 封
- （選用）RS256 非對稱簽章 + `/.well-known/jwks.json`，其他服務不需要持有簽章金鑰就能驗證 token
- nginx 反向代理（取代 IIS），對外只曝露一個入口，並在 nginx 層額外做一層 rate limit
- 設定的 Port 被占用時會給清楚的錯誤訊息並正常結束，不會噴一堆看不懂的 stack trace
- Serilog 結構化 log（含每個 HTTP 請求的存取記錄）
- 自動化測試（xUnit）：`AuthService` 的單元測試，加上用 `WebApplicationFactory` 跑真實管線的整合測試（Cookie、CSRF、鎖定、限流、安全標頭），CI 會實際擋下測試失敗與有已知弱點的相依套件
- Docker Compose 一鍵部署（nginx + API + SQL Server + Redis），全部服務都有 healthcheck

## 技術棧

- ASP.NET Core 9（Web API）
- Entity Framework Core 9 + SQL Server
- JWT Bearer（驗證）＋ Cookie（傳遞方式）
- Redis（撤銷資訊、refresh token、登入失敗計數、驗證碼；用 `StackExchange.Redis` 直接操作，因為需要「取出並刪除」「遞增並設定期限」這類原子操作）
- Scalar（OpenAPI 文件 UI）
- Serilog（結構化 log）
- nginx（反向代理）
- xUnit + EF Core InMemory（單元測試）

> 原本有用 AutoMapper 做 DTO→Entity 映射，但 AutoMapper 自 v13 起改為商業授權（Lucky Penny Software），正式營運需要付費授權。由於專案裡只有一個單欄位映射，已改為手動映射並移除這個依賴，避免授權風險。

## 專案結構

```
Mini-SSO/
├── Controllers/AuthController.cs      # 登入/註冊/登出/refresh/第三方登入/CSRF/me 端點
├── Services/
│   ├── AuthService.cs                 # 業務邏輯（登入鎖定、登入鏈/refresh token、註冊、重設密碼、ExternalLoginAsync）
│   ├── TokenStore.cs                  # Redis 上的資料：撤銷資訊、refresh token、驗證碼、鎖定計數、寄信冷卻
│   ├── KeyValueStore.cs               # TokenStore 底下的儲存介面（含原子操作）與 Redis 實作
│   ├── JwtSigningKeys.cs              # JWT 簽章金鑰（HS256 / 選用 RS256）與啟動時的金鑰檢查
│   ├── PasswordPolicy.cs              # 密碼政策
│   └── EmailService.cs                # 信件內容 + 背景寄信佇列（Resend）
├── Model/
│   ├── Entities/                      # EF Core Entity（Users, UserLogin, AuthContext）
│   └── Dtos/                          # LoginDto, CreateUserDto, CurrentUserDto
├── Common/
│   ├── Enums/ProviderEnums.cs         # 支援的登入 provider 列舉
│   ├── Exceptions/                    # 自訂例外，統一由 GlobalExceptionHandler 處理
│   └── Filters/ApiAntiforgeryAttribute.cs  # 純 API 專案用的 CSRF 驗證 filter
├── Middleware/GlobalExceptionHandler.cs
├── Seed/SeedUser.cs                   # 啟動時若無使用者，可選擇建立初始帳號（預設關閉）
├── Migrations/                        # EF Core migrations
├── Program.cs                         # 組合根：JWT / OAuth / CORS / CSRF / Redis / 健康檢查 / DB / 安全標頭
└── Dockerfile
Mini-SSO.Tests/
├── AuthServiceTests.cs                 # AuthService 單元測試（登入/鎖定/SSO 綁定/撤銷等）
├── AuthServiceSecurityTests.cs         # 攻擊情境：token 重複使用、搶註帳號、寄信濫用、金鑰檢查
├── ApiIntegrationTests.cs              # 用真實管線跑的 HTTP 層整合測試
└── TestInfrastructure.cs               # Redis 的記憶體替身 + 可手動撥快的時鐘
docs/
└── FRONTEND_INTEGRATION.md            # 前端串接指南
nginx/
└── nginx.conf                         # 反向代理設定（對外入口，含 rate limit）
docker-compose.yml                     # nginx + API + SQL Server 一鍵部署
.env.example                           # 環境變數範本
```

## 資料模型

- **Users**：`UserId, UserName, Email, PasswordHash(可為 null), CreateAt, UpdateAt`。`PasswordHash` 為 `null` 代表這是純第三方登入建立的帳號，沒有密碼。
- **UserLogin**：`(Provider, ProviderKey)` 複合主鍵，對應到 `UserId`。一個使用者可以綁定多個第三方帳號；同一個第三方帳號只能綁定一個使用者（唯一索引）。

以下資料**不放 SQL Server，放 Redis**（見 `Services/TokenStore.cs`），因為本質上是有 TTL、用完即丟的暫存資料，用 Redis 的原生過期機制比在關聯式資料庫裡存一張表、還要另外寫背景工作清理來得直接。key 一律以 `mini-sso:v2:` 開頭；refresh token 與忘記密碼 token 只存 SHA-256 雜湊，Redis 資料外洩也換不回能用的 token：
- **撤銷資訊**：單一 access token（`revoked:{jti}`）、整條登入鏈（`family-revoked:{sid}`）、某使用者在某時間點之前簽發的全部 token（`user-revoked-before:{userId}`）。
- **Refresh token**：`refresh:{sha256(token)}` → 使用者、登入鏈 ID、登入時間、絕對期限；換掉之後留一個 `refresh-used:{sha256(token)}` 的記號，用來偵測重複使用。
- **登入失敗計數與鎖定**（`login-fail:*` / `login-lock:*`）、**Email 驗證碼**、**忘記密碼 token**、**寄信冷卻**。

## 認證流程

### 帳號密碼

`POST /api/auth` 驗證成功後，`AuthService.IssueSessionAsync` 開一條新的登入鏈、簽發 JWT，寫入 `HttpOnly` 的 `token` Cookie（`SameSite=Lax`；非 `Development` 環境一律 `Secure`）。之後的請求由 `JwtBearer` 驗證這個 Cookie（見 `Program.cs` 的 `OnMessageReceived`，會從 `Request.Cookies["token"]` 讀 token，而不是走標準的 `Authorization` header）。

登入失敗次數分兩層計算（都存 Redis，用原子遞增的計數器），鎖定中會丟 `TooManyRequestsException`（→ `429`，帶 `Retry-After` header）：

- **帳號層**：同一個帳號不管從哪個 IP 來，10 分鐘內錯 5 次就鎖 10 分鐘。擋的是「換 IP 繼續猜同一個帳號」。只有這個帳號自己登入成功才會清掉計數。
- **IP 層**：同一個 IP 在 10 分鐘內錯 20 次就鎖 10 分鐘。擋的是「同一個來源拿少數幾個密碼去試一大堆帳號」。門檻比帳號層寬，因為學校／公司常常很多人共用一個對外 IP；登入成功**不會**清掉它，否則攻擊者只要穿插登入自己的帳號就永遠鎖不到。

為避免帳號枚舉，帳號不存在跟密碼錯誤回傳同一種訊息；帳號不存在時也會對一個假雜湊跑一次比對，讓兩種情況的回應時間接近。密碼正確但信箱未驗證不算失敗。帳號層鎖定的代價是別人可以故意打錯讓你暫時無法用密碼登入——第三方登入與忘記密碼不受影響，重設密碼成功會解鎖。

### JWT 撤銷（登出真的會讓 token 失效）

原本登出只是清掉 `token` Cookie，JWT 本身在簽發時設定的到期時間之前，其實還是有效的 token（例如被複製到別的地方，到期前都還能用）。現在的做法：

- 登出時（`AuthController.Logout`）呼叫 `AuthService.LogoutAsync`：手上的 access token 還有效的話把它的 `jti` 寫進 Redis（TTL = 它原本還剩多久到期），並把 refresh token 所屬的整條登入鏈作廢。
- `Program.cs` 的 `AddJwtBearer` 加了 `OnTokenValidated` 事件：每次驗證 JWT 時，一次往返查三件事——這顆 `jti` 被登出了嗎、這個使用者在這顆 token 簽發（`iat`）之後有沒有改密碼或登出全部裝置、這顆 token 所屬的登入鏈（`sid`）被作廢了嗎——任何一項成立就 `context.Fail(...)`（`401`）。
- 不需要額外的背景清理工作——Redis 的 TTL 到了會自己清掉這個 key。

### Refresh Token（access token 過期後不用重新登入）

帳密登入、SSO 登入成功後，除了 `token`（access token，短效）Cookie，還會發一個 `sso_refresh` Cookie（`HttpOnly`、`Path=/api/auth`）。跟 `token` 不同，這顆**預設不帶 `Domain`**：access token 要給父網域下的其他服務驗證身分所以共用，refresh token 只有 Mini-SSO 自己用得到，不該送到其他子站。

例外是「各個前端把 `/api/auth` 反向代理到自己網域底下」的部署（瀏覽器看到的是 `app1.example.com/api/auth`、`app2.example.com/api/auth`……）：不共用的話 refresh cookie 會變成每個前端各自一顆，在 app1 登入後到 app2，access token 一過期就得重新登入。這種部署把 `Cookie:RefreshDomain`（compose 是 `COOKIE_REFRESH_DOMAIN`）設成跟 `Cookie:Domain` 一樣的父網域，維持「登入一次、各站都能自動續期」；代價是父網域下每個子站都會收到這顆 cookie。

```
POST /api/auth/refresh
```
- 從 `sso_refresh` Cookie 讀值，到 Redis **取出並刪除**（原子操作，同一顆 token 就算被兩個請求同時送進來，也只有一個換得到）。
- 找不到（沒有／過期／已用過／已撤銷）→ `401`。
- 找到 → **rotate**：簽發一組全新的 access token + refresh token，用新 Cookie 蓋掉舊的。

幾個重點：

- **登入鏈（family）**：同一次登入一路換出來的 refresh token 屬於同一條鏈，access token 的 `sid` claim 也是它。
- **重複使用偵測**：已經換掉的 refresh token 又被拿來用（超過 30 秒的寬限期，寬限期是給「兩個分頁同時 refresh」這種正常情況的），代表它同時在兩個人手上——整條鏈直接作廢，兩邊都要重新登入。
- **兩種期限**：`Jwt:RefreshExpireDays`（手機是 `RefreshExpireDaysMobile`）是「多久沒用就過期」，每次換發重新計算；`Jwt:RefreshAbsoluteDays`（預設 180）是從登入那一刻起算的上限，不管換得多勤快都不能超過。
- **登出**（`POST /api/auth/logout`）會把整條鏈作廢。這支不需要有效的 access token——access token 過期後只靠 refresh cookie 一樣能登出。
- **重設密碼**與**登出全部裝置**（`POST /api/auth/logout-all`）會讓該帳號在那之前簽發的所有 access／refresh token 一起失效。

### 全站流量保護（Rate Limiting）

兩層防護，各自獨立：
- **應用層**：`Program.cs` 用 ASP.NET Core 內建的 `AddRateLimiter`，依來源 IP 分桶，每 10 秒最多 30 個請求（可爆發到部分緩衝），涵蓋所有端點。超過回 `429`。
- **nginx 層**：`nginx.conf` 的 `limit_req_zone`，作為第二層、更前置的防護。
- **特定端點加嚴**：會寄信的 `/create`、`/resend-confirmation`、`/forgot-password` 同一 IP 10 分鐘合計 3 次；`/valid/username` 同一 IP 每分鐘 30 次。寄信另外還有「依收件信箱」的限制（60 秒一封、一小時 5 封），擋的是很多來源一起轟炸同一個信箱。

跟登入鎖定是不同層次：登入鎖定是「防暴力破解密碼」，這裡的 rate limit 是「防單純的流量灌爆」，兩者互不取代。

### CSRF

用**簡易版雙提交 Cookie**：`GET /api/auth/csrf` 產生一個隨機 token（`Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32))`），同時寫進非 HttpOnly 的 `XSRF-TOKEN` Cookie，也回在 JSON body 的 `csrfToken` 欄位。`Common/Filters/ApiAntiforgeryAttribute.cs` 套用在 `Login`、`Create`、`Logout` 三個端點，驗證規則就是 **`X-CSRF-TOKEN` header 的值要跟 `XSRF-TOKEN` cookie 的值完全相等**（`string.Equals(..., Ordinal)`），沒有其他隱藏邏輯。

一開始用的是 ASP.NET Core 內建的 `IAntiforgery`（`Program.cs` 的 `AddAntiforgery` + `IAntiforgery.ValidateRequestAsync`），後來換掉了，原因：
1. 內建版本的 cookie 值跟 header 值是**故意設計成不同**（同一把密鑰產生、互相配對驗證，不是字串相等），跟大多數前端框架/既有系統的慣例（例如 Angular 的 `HttpClientXsrfModule`：讀 `XSRF-TOKEN` cookie 值原封不動送回 header）對不上，串接既有前端系統時會直接撞 `AntiforgeryValidationException: The cookie token and the request token were swapped`。
2. 內建版本還會把 token 跟當下的登入狀態（claims）綁在一起，登入前拿的 token 登入後會失效，前端要多做「登入後重新拿一次」的處理。

換成簡易版之後兩個問題都不見了，前端怎麼串接看 [docs/FRONTEND_INTEGRATION.md](docs/FRONTEND_INTEGRATION.md) 的「CSRF 保護」章節。

> 順便留意：token 產生方式選用 **hex** 而不是 Base64。Base64 的 `/`、`+`、`=` 這幾個字元，ASP.NET Core 寫入 `Set-Cookie` 時會被 percent-encode（例如 `/` 變成 `%2F`），但 JSON body 回的是沒編碼過的原始值——如果前端是讀 `document.cookie`（瀏覽器不會自動解碼）取值來當 header 送，會跟伺服器內部解碼過的 cookie 值對不起來。Hex 只有 `0-9a-f`，沒有這個問題，這個坑我們真的踩過一次才發現，故意寫在這裡提醒。

### 第三方登入（Google / GitHub）

1. `GET /api/auth/external/{provider}/login` → 用 `ExternalCookie`（暫存 sign-in scheme）發起 Challenge，導向 provider 的授權頁。
2. Provider 導回內建的 callback path（`/signin-google`、`/signin-github`，由對應的 Authentication Handler 處理，不會進到 Controller）。
3. Handler 驗證成功後導向 `GET /api/auth/external/{provider}/callback`（我們自己的 Controller action）。
4. Controller 讀出 `ExternalCookie` 裡的 claims（`NameIdentifier` 當作 `ProviderKey`、`Email`），呼叫 `AuthService.ExternalLoginAsync`：
   - 已有對應的 `UserLogin` → 直接回傳綁定的使用者。
   - 沒有 `UserLogin` 但 Email 已存在 → 綁定到既有帳號。如果那個帳號是用帳密註冊、但**信箱從來沒驗證過**，綁定時會把它原本的密碼清掉——那組密碼可能是別人搶先用這個信箱註冊時設的。
   - 都沒有 → 建立新使用者（`PasswordHash = null`）+ 新的 `UserLogin`。
5. 簽發本地 JWT，寫入 `token` Cookie，導向 `Frontend:RedirectUrl`。

未設定 `ClientId`/`ClientSecret` 的 provider **完全不會被註冊**到 ASP.NET Core 的 Authentication 中介層（見 `Program.cs` 的 `isGoogleConfigured` / `isGitHubConfigured` 判斷），呼叫其 `/login` 會回 `503`，不會導致服務啟動失敗或整個 API 500。

> 因為是直接拿 provider 給的 Email 去對既有帳號，所以只採用 provider **驗證過**的 Email：Google 檢查 `email_verified`；GitHub 一律改用 `https://api.github.com/user/emails` 裡 primary 且 verified 的那一個（不採用套件自己從 `/user` 或 primary 欄位填的值，那個不保證驗證過）。拿不到驗證過的 Email 就拒絕登入。

## 部署拓樸：nginx 反向代理

Docker Compose 部署下，對外只有 `nginx` 這一個入口（取代原本規劃的 IIS），`api` 容器**不對外開 port**（`expose` 而非 `ports`），只有 `nginx` 能透過 compose 內部網路連到它。拓樸大致是：

```
外部請求 → nginx（:12080 對外，內部轉發到 api:8080）→ api（無對外 port）→ db
```

這個設計有兩個連動的地方要注意，都已經在 `Program.cs` 處理：

1. **`UseForwardedHeaders`**：因為所有請求實際上都是從 `nginx` 轉發過來的，`api` 直接看到的來源 IP、Scheme 都會是 nginx 的，不是真正的使用者。`nginx.conf` 有設定 `X-Forwarded-For`/`X-Forwarded-Proto`，`Program.cs` 用 `UseForwardedHeaders` 讀回來，覆寫 `HttpContext.Connection.RemoteIpAddress` 跟 `Request.Scheme`。**這是登入鎖定功能（依 IP 判斷）跟 Cookie 的 `Secure` 判斷能正確運作的前提**，少了這段，登入鎖定會鎖到 nginx 自己的 IP（等於全站共用一個鎖），Cookie 的 Secure 也會永遠判斷成 false。因為 `api` 沒有對外開 port，唯一進得來的只有 `nginx`，所以這裡直接信任所有來源的 forwarded header（沒有另外設定 `KnownProxies` 白名單）是安全的。
2. **nginx 層的 rate limit**：`nginx.conf` 用 `limit_req_zone` 對所有請求做一層基本的流量限制（每秒 20 個請求、可爆發到 40 個），跟應用層的登入鎖定是不同層次的防護，就算某個 action 還沒被寫成有鎖定邏輯，nginx 這層還是有基本防護。
3. **真實來源 IP**：這台 nginx 前面通常還有一層（Cloudflare Tunnel、或主機上其他前端的 nginx），所以它直接看到的連線來源是「上一層代理」而不是使用者。`nginx.conf` 用 `real_ip` 模組處理：只有連線來自信任的代理時，才從它帶來的 `X-Forwarded-For` 由右往左找出真正的使用者 IP，再把這個單一的 IP 覆寫進 `X-Forwarded-For` 傳給後端。少了這段，所有使用者會被算成同一個 IP，任何人打錯幾次密碼就會讓全站一起被鎖。`X-Forwarded-Proto` 也一樣只採信來自信任代理的值。信任名單在 nginx 啟動時由 `nginx/trusted-proxies.sh` 產生：本機、`172.16.0.0/12`（Docker 預設的 bridge 網段）、**nginx 容器自己所在的網段（自動偵測）**，再加上 `.env` 的 `TRUSTED_PROXIES`。自動偵測是必要的——主機上的 Docker 網路一多，`172.17`～`172.31` 用完後 Docker 會改配 `192.168.x.x/20`，寫死 `172.16.0.0/12` 就不夠了。需要手動加進 `TRUSTED_PROXIES` 的只有兩種：上一層代理在另一台機器上；或上一層是同一台主機上的另一個容器、而它的 Docker 網段不在 `172.16.0.0/12` 裡。
4. **對外的 port 預設只綁 `127.0.0.1`**：nginx 的 `12080` 與 SQL Server 的 `1433` 都只有主機本身連得到，區網內其他機器不能繞過上一層代理直接連進來。用 `.env` 的 `NGINX_BIND_ADDR` / `DB_BIND_ADDR` 調整（port 本身是 `NGINX_PORT` / `DB_PORT`）。**注意**：同一台主機上有其他 compose 專案的容器要透過 `host.docker.internal` 連進來（例如各個前端的 nginx 把 `/api/auth` 轉過來）時，`127.0.0.1` 它們連不到，`NGINX_BIND_ADDR` 要設成 `0.0.0.0`。這時區網的機器也連得到這個 port，但它們不在信任名單裡，偽造的 `X-Forwarded-For` 不會被採用。

之後要上真正的 HTTPS，`nginx.conf` 底部有註解好的範例（開 443、掛憑證），把註解打開、把憑證掛進 volume 即可，`Program.cs` 這邊不用改。

> **踩過的坑 1**：`nginx.conf` 的 `proxy_set_header Host` 一定要用 `$http_host`，不能用 `$host`——nginx 的 `$host` 變數**不含 port**，只會是 `localhost`，不會是 `localhost:12080`。這會導致後端算出來的 Google/GitHub OAuth `redirect_uri` 少了 port（變成 `http://localhost/signin-google`），跟你在 Google/GitHub 後台登記的網址（帶 port）對不起來，SSO 登入會一直失敗，而且錯誤訊息不會直接告訴你是這個原因，要自己 curl `/api/auth/external/google/login` 看 `Location` header 裡的 `redirect_uri` 才找得到。

> **踩過的坑 2**：`nginx.conf` 原本用 `upstream { server api:8080; }` 搭配 `proxy_pass http://mini_sso_api;`，這種寫法 nginx 只會在**啟動當下**把 `api` 這個服務名稱解析成 IP 並快取住。開發時常常會單獨 `docker compose up -d` 重建 `api` 容器（例如改完 `.env` 之後），容器會換一個新的內部 IP，但 nginx 沒有重啟就還在打舊 IP，變成 `502 Bad Gateway`（nginx log 會看到 `connect() failed (111: Connection refused)`）。修法是用 `resolver 127.0.0.11 valid=10s;`（Docker 內建 DNS）搭配 `set $api_upstream http://api:8080; proxy_pass $api_upstream;`（用變數而不是寫死的 upstream block），讓 nginx 每次請求都重新解析，不會卡住舊 IP。**之後只要重建了 `api` 容器，記得順便確認一下 nginx 是否還連得上**（如果改的是 nginx.conf 本身則一定要 `docker compose restart nginx`）。

## API 端點

| Method | Path | 說明 | 需要登入 | 需要 CSRF token |
|---|---|---|---|---|
| GET | `/api/auth/csrf` | 取得 CSRF token | 否 | - |
| POST | `/api/auth` | 帳密登入（同帳號失敗 5 次或同 IP 失敗 20 次鎖 10 分鐘），成功會發 access + refresh token | 否 | 是 |
| POST | `/api/auth/refresh` | 用 refresh token 換一組新的 access + refresh token（rotate） | 否（靠 `sso_refresh` Cookie） | 是 |
| POST | `/api/auth/create` | 註冊新帳號（會寄驗證信，同 IP 10 分鐘 3 次） | 否 | 是 |
| GET | `/api/auth/valid/username?username=` | 查詢帳號是否可用（同 IP 每分鐘 30 次） | 否 | - |
| POST | `/api/auth/logout` | 登出（作廢整條登入鏈，不是只清 Cookie）；access token 已過期也能呼叫 | 否（有什麼 token 就撤銷什麼） | 是 |
| POST | `/api/auth/logout-all` | 登出全部裝置（該帳號所有登入一起失效） | 是 | 是 |
| GET | `/api/auth/me` | 取得目前登入者資料（UserId/UserName/Email/是否有密碼/已綁定的 provider） | 是 | - |
| GET | `/api/auth/external/{provider}/login` | 觸發第三方登入（`google` / `github`） | 否 | - |
| GET | `/api/auth/external/{provider}/callback` | 第三方登入回呼（供 provider 導回，不用手動呼叫） | 否 | - |
| GET | `/healthz` | 健康檢查（含 DB 連線檢查） | 否 | - |
| GET | `/.well-known/jwks.json` | JWT 驗證用的公鑰（只有 RS256 模式才有） | 否 | - |

本機開發（`Development` 環境）啟動後可到 `/scalar/v1` 看互動式 API 文件；其他環境預設關閉，要開的話設 `OpenApi:Enabled=true`（compose 是 `.env` 的 `OPENAPI_ENABLED`）。

前端如何呼叫這些 API，請看 [docs/FRONTEND_INTEGRATION.md](docs/FRONTEND_INTEGRATION.md)。

## 環境設定

所有可設定項目都定義在 `Mini-SSO/appsettings.json`（不含任何密鑰；本機開發用的預設值放在只有 `Development` 環境會載入的 `appsettings.Development.json`），部署時用環境變數覆蓋（ASP.NET Core 慣例：`Section:Key` → 環境變數 `Section__Key`）：

| 環境變數 | 對應設定 | 說明 |
|---|---|---|
| `ConnectionStrings__DefaultConnection` | `ConnectionStrings:DefaultConnection` | SQL Server 連線字串 |
| `Redis__ConnectionString` | `Redis:ConnectionString` | Redis 連線字串（撤銷黑名單 + refresh token 存放），docker-compose 內固定是 `redis:6379` |
| `Jwt__Key` / `Jwt__Issuer` / `Jwt__Audience` / `Jwt__ExpireMinutes` | `Jwt:*` | JWT（access token）簽章金鑰與有效期。非 `Development` 環境下，`Jwt:Key` 是範例檔的佔位值或不到 32 bytes 會**拒絕啟動** |
| `Jwt__PrivateKeyPem` / `Jwt__PrivateKeyPath` | `Jwt:PrivateKey*` | （選用）RSA 私鑰，設定後改用 RS256 簽章並開放 `/.well-known/jwks.json`，不再使用 `Jwt:Key` |
| `Jwt__RefreshExpireDays` / `Jwt__RefreshExpireDaysMobile` | `Jwt:RefreshExpireDays*` | Refresh token 多久沒用就過期（天），預設 30／手機 90 |
| `Jwt__RefreshAbsoluteDays` | `Jwt:RefreshAbsoluteDays` | 一次登入最長維持幾天，預設 180 |
| `Cookie__Domain` | `Cookie:Domain` | `token` Cookie 要共用給哪個父網域 |
| `Cookie__RefreshDomain` | `Cookie:RefreshDomain` | refresh cookie 要共用給哪個父網域。預設留空 = 只回給發出它的那個網域。各前端把 `/api/auth` 代理到自己網域底下的部署才需要設（見「Refresh Token」） |
| `Cookie__AlwaysSecure` | `Cookie:AlwaysSecure` | 登入相關 Cookie 是否一律加 `Secure`。非 `Development` 環境預設 `true` |
| `Lockout__*` | `Lockout:*` | 登入鎖定的門檻：`MaxFailedAttemptsPerAccount`（5）、`MaxFailedAttemptsPerIp`（20）、`WindowMinutes`（10）、`LockMinutes`（10） |
| `Authentication__Google__ClientId` / `...ClientSecret` | `Authentication:Google:*` | Google OAuth 憑證 |
| `Authentication__GitHub__ClientId` / `...ClientSecret` | `Authentication:GitHub:*` | GitHub OAuth 憑證 |
| `Frontend__RedirectUrl` | `Frontend:RedirectUrl` | SSO 登入完成後導回的前端網址 |
| `Cors__AllowedOrigins` | `Cors:AllowedOrigins` | 允許呼叫本 API 的前端網域，逗號分隔 |
| `Seed__CreateDefaultAdmin` | `Seed:CreateDefaultAdmin` | 資料庫是空的時候是否建立初始帳號，預設 `false` |
| `Seed__AdminUserName` / `...AdminPassword` / `...AdminEmail` | `Seed:*` | 初始帳號的帳密/信箱。開啟時三個都要給，非 `Development` 環境下密碼必須通過密碼政策，否則拒絕啟動 |
| `OpenApi__Enabled` | `OpenApi:Enabled` | 是否開放 `/scalar/v1` 與 `/openapi`，預設只有 `Development` 開 |
| `AllowedHosts` | `AllowedHosts` | 允許的 `Host` header（分號分隔），預設 `*`。要限制的話記得包含 `localhost`（容器內的健康檢查用） |

## 申請第三方登入金鑰

### Google

1. 前往 [Google Cloud Console → API 和服務 → 憑證](https://console.cloud.google.com/apis/credentials)
2. 建立「OAuth 用戶端 ID」，應用程式類型選「網頁應用程式」
3. 已授權的重新導向 URI 填：`http(s)://<你的網域或host:port>/signin-google`
4. 取得 `Client ID` / `Client Secret`，填入 `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET`

### GitHub

1. 前往 GitHub → Settings → Developer settings → OAuth Apps → New OAuth App
2. Authorization callback URL 填：`http(s)://<你的網域或host:port>/signin-github`
3. 取得 `Client ID`，並產生一組 `Client Secret`，填入 `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`

> Redirect URI 一定要跟實際部署網址（含 port）完全一致，否則會出現 `redirect_uri_mismatch`。本機用 `dotnet run` 測試時預設是 `http://localhost:5274`；用 docker-compose 跑則是你在 `docker-compose.yml` 設定的對外 port（預設 `12080`）。

> ~~Microsoft Entra ID~~：原規劃有納入，目前依需求不提供；`Common/Enums/ProviderEnums.cs` 中仍保留 `Microsoft` 列舉值供未來擴充，但沒有對應的登入流程程式碼。

## 本機開發（不用 Docker）

```bash
cd Mini-SSO
dotnet user-secrets set "Authentication:Google:ClientId" "..."
dotnet user-secrets set "Authentication:Google:ClientSecret" "..."
dotnet user-secrets set "Authentication:GitHub:ClientId" "..."
dotnet user-secrets set "Authentication:GitHub:ClientSecret" "..."
dotnet run
```

需要本機或可連線的 SQL Server，以及一個 Redis（預設抓 `localhost:6379`，本機開發最簡單就是 `docker run -p 6379:6379 redis:7-alpine` 開一個）。`appsettings.Development.json` 的連線字串預設是 `Server=localhost` + Windows 驗證；你的 SQL Server 不是這樣的話，用 `dotnet user-secrets set "ConnectionStrings:DefaultConnection" "..."` 覆蓋（不要把帶帳密的連線字串寫回設定檔）。啟動時會自動執行 EF Core migration，並在資料庫是空的時候建立開發用帳號 `admin` / `admin123`（只有 `Development` 環境會這樣做，設定在 `appsettings.Development.json`；JWT 也是用那個檔案裡的開發用金鑰）。

## Docker 一鍵部署

```bash
cp .env.example .env
# 編輯 .env，填入 SA_PASSWORD / DB_APP_PASSWORD / JWT_KEY / GOOGLE_*/GITHUB_* / CORS_ALLOWED_ORIGINS 等

docker compose up -d --build
```

`docker-compose.yml` 會啟動下列服務：
- `db`：SQL Server 2022，資料存在 named volume `mssql-data`，有 healthcheck；`1433` 預設只綁主機的 `127.0.0.1`
- `db-init`：一次性工作，用 `sa` 建立（或更新）`api` 專用的資料庫帳號 `mini_sso_app`（只有 `Auth` 資料庫的權限，見 `db/init-app-user.sql`），跑完就結束；資料庫還沒準備好時會自動重試
- `redis`：Redis 7，資料存在 named volume `redis-data`，有 healthcheck
- `api`：本專案，等 `db`、`redis` healthy、`db-init` 跑完後才啟動，啟動時自動跑 migration；用 `mini_sso_app` 連資料庫，容器裡沒有 `sa` 的密碼；**不對外開 port**
- `nginx`：反向代理，對外的入口，等 `api` healthy 後才啟動；`12080` 預設只綁主機的 `127.0.0.1`

啟動完成後：
- API（透過 nginx）：`http://localhost:12080`
- API 文件：預設關閉，`.env` 設 `OPENAPI_ENABLED=true` 後在 `http://localhost:12080/scalar/v1`

停止／清除：
```bash
docker compose down        # 停止，保留資料
docker compose down -v     # 停止並刪除資料庫資料
```

> 若你的 Windows 環境裡 `12080` 剛好落在系統保留的通訊埠範圍（`netsh interface ipv4 show excludedportrange protocol=tcp` 可查），`docker-compose up` 會綁定失敗，換一個 `docker-compose.yml` 裡 `nginx.ports` 的對外 port 即可（`api` 不對外開 port，不用改它）。

### 從舊版升級要注意的事

這一版動到了 token 的存放格式與部署設定，升級前先看過：

- **`.env` 要新增 `DB_APP_PASSWORD`**（`api` 專用資料庫帳號的密碼），沒設的話 `docker compose up` 會直接報錯。
- **`JWT_KEY` 不能再是範例檔的佔位值**，也不能短於 32 bytes，否則 `api` 會拒絕啟動。
- **所有使用者要重新登入一次**：Redis 裡的資料換了格式（key 前綴變成 `mini-sso:v2:`），舊的 refresh token 全部失效；缺少 `iat` claim 的舊 access token 也不再接受。
- **refresh cookie 改名為 `sso_refresh`，而且預設不再帶 `Domain`**。前端是直接呼叫 Mini-SSO 網域的話不受影響；如果各個前端是把 `/api/auth` 反向代理到自己的網域底下，要在 `.env` 設 `COOKIE_REFRESH_DOMAIN`（跟 `COOKIE_DOMAIN` 同值），否則換到另一個前端之後 access token 一過期就得重新登入。
- **nginx 的 `12080` 與 db 的 `1433` 預設只綁 `127.0.0.1`**。下列情況要設 `NGINX_BIND_ADDR=0.0.0.0`：同一台主機上其他 compose 專案的容器透過 `host.docker.internal` 連進來（各前端的 nginx 轉發 `/api/auth` 就是這種）；或 Cloudflare Tunnel／上一層代理不在同一台主機上（這種還要把它的 IP 加進 `TRUSTED_PROXIES`）。
- **正式環境的 Cookie 一律 `Secure`**。要用純 HTTP 測試（而且不是 `localhost`）時設 `COOKIE_ALWAYS_SECURE=false`。
- **不再自動建立 `admin` / `admin123`**，API 文件（`/scalar/v1`）預設關閉。
- 資料庫會多跑一個 migration，移除已經不用的 `LoginAttempts` 資料表（登入失敗計數改存 Redis）。
- 密碼政策變嚴（至少 8 碼），只影響之後的註冊與重設密碼，既有帳號照常登入。前端如果有寫死「至少 6 碼」的提示文字要跟著改。
- `POST /api/auth/logout` 不再回 `401`：沒登入、或 access token 已過期時呼叫一樣回 `200`。

### Port 被占用時會發生什麼事

不管是本機 `dotnet run` 還是容器內，如果設定的 Port 已經被其他程式占用，服務會印出清楚的錯誤訊息並以非 0 的結束碼結束（不是丟一堆看不懂的 .NET stack trace）：

```
========================================
啟動失敗：設定的 Port 已經被其他程式占用，請更換 Port 號後再試一次。
可透過環境變數 ASPNETCORE_HTTP_PORTS（或 ASPNETCORE_URLS / --urls）指定其他 Port。
原始錯誤：Failed to bind to address http://127.0.0.1:5399: address already in use.
========================================
```
這是 `Program.cs` 裡包住 `app.RunAsync()` 的 try/catch 處理的（判斷 `IOException` 的內層例外是不是 `AddressInUseException`）。Docker Compose 場景下這個情況比較少見（`api` 不對外開 port，`nginx` 的對外 port 若衝突會是 Docker 自己回報 bind 失敗，像這次你遇到的 `8080` 落在 Windows 保留範圍，就是這種情況，不是這支程式的錯誤訊息），主要是本機開發、或多個環境共用同一台機器時會用到。

## 單元測試

`Mini-SSO.Tests` 用 xUnit + EF Core InMemory provider，Redis 則用記憶體替身（`TestInfrastructure.cs`，含一個可以手動撥快的時鐘），不需要真的 SQL Server 或 Redis。分三個檔案：

- `AuthServiceTests.cs`：`AuthService` 的基本行為——登入成功/失敗/鎖定、SSO 建立新帳號/綁定既有帳號、`/me`、token 撤銷與 refresh rotate 等。
- `AuthServiceSecurityTests.cs`：針對攻擊情境——refresh token 重複使用、絕對期限、改密碼後舊登入失效、搶註帳號、寄信冷卻、密碼政策、JWT 金鑰檢查與 RS256。
- `ApiIntegrationTests.cs`：用 `WebApplicationFactory` 把 `Program.cs` 的真實管線以 `Production` 環境跑起來，從 HTTP 層驗證 Cookie 屬性、CSRF、鎖定、限流、安全標頭、API 文件是否關閉。

```bash
dotnet test Mini-SSO.sln
```

CI（`.github/workflows/ci.yml`）現在會真的執行這個指令並在測試失敗時擋下建置（原本的 `continue-on-error: true` 已移除）。

> 自動化測試涵蓋不到的是部署設定本身：`nginx.conf`（真實 IP 的判斷）、`docker-compose.yml`、`db/init-app-user.sql` 要在 Docker 環境實際跑起來才驗證得到——這部分的實機驗證紀錄見下方 UAT。

## 測試紀錄（UAT）

### 安全性強化後的實機驗證（2026-12-26）

在跟正式環境同一台主機上，另外起一套獨立的 compose 專案（不同的專案名稱、port、資料卷）實測：

- [x] 全新安裝：`db-init` 建立專用帳號、migration、seed 都自動完成；應用程式的資料庫連線全部是 `mini_sso_app`，該帳號不是 sysadmin
- [x] 從上一版原地升級（先用上一版的映像與 compose 跑起來並產生資料，再換成這一版）：使用者資料保留、`LoginAttempts` 資料表被移除、上一版發的 access／refresh token 失效、既有帳號用原本的密碼照常登入、登入時清掉舊名稱的 `refresh_token` cookie
- [x] nginx 真實 IP：單層代理、經過前端 nginx 的兩層代理都能取得使用者 IP；使用者自己偽造的 `X-Forwarded-For` 不被採用；從區網直連並偽造 `X-Forwarded-For`／`X-Forwarded-Proto` 一律不採用；nginx 所在的 Docker 網段是 `192.168.x.x/20` 時自動偵測仍然正確
- [x] Cookie 屬性、CSRF、JWT claims（仍是 HS256，其他服務驗得過）
- [x] 真實 Redis 上的原子操作：同一顆 refresh token 同時送 6 次只有 1 次換得到；寬限期後重複使用會讓整條登入作廢；所有 key 都有期限
- [x] 登出（含 access token 已過期）、登出全部裝置
- [x] 帳號層與 IP 層登入鎖定、註冊／帳號查詢限流、密碼政策、信箱驗證碼
- [x] `api` 容器重啟後 nginx 不用重啟、既有登入仍然有效；SQL Server 重啟後 `db-init` 不會搶在資料庫載入完成前執行

沒有涵蓋：實際寄信（測試環境沒有設 Resend 金鑰）、Google／GitHub 的實際登入、用 `Mini-SSO/Dockerfile` 從原始碼建置映像（測試時是把本機發佈的結果疊在上一版映像的 runtime 上）。

> **注意**：下面是安全性強化**之前**的手動驗證紀錄，留作參考。其中幾項的行為已經改變：不再自動 seed 預設帳號、未登入呼叫 `/logout` 現在回 `200`、`LoginAttempts` 資料表已移除（改存 Redis）。

以下項目已在 Docker Compose（全新 volume、`--no-cache` 重build）與本機 `dotnet run` 環境下手動驗證通過：

- [x] 全新環境 `docker compose up` 自動建表 + seed 預設帳號，不需手動介入
- [x] 帳密登入成功／密碼錯誤回 400／登出後 Cookie 被清除
- [x] 未帶 Cookie 呼叫 `/api/auth/logout` 回 401
- [x] Google 登入：成功建立新帳號（`PasswordHash` 為 `null`），`UserLogin` 正確記錄 `(Provider, ProviderKey)`
- [x] GitHub 登入：同上，且驗證了 Email 私人時的 fallback 抓取邏輯
- [x] 同一個第三方帳號重複登入 → 綁回原本的使用者，不產生重複帳號
- [x] 未設定金鑰的 provider 呼叫 `/login` 回 `503`，服務其餘功能不受影響
- [x] CORS：白名單網域的 preflight 請求正確回傳 `Access-Control-Allow-Origin`，非白名單網域被擋下
- [x] CSRF：沒帶 `X-CSRF-TOKEN` 呼叫 `/api/auth`、`/create`、`/logout` 回 `400`；帶正確 token 可正常呼叫
- [x] 登入鎖定：連續 5 次密碼錯誤後，第 6 次（即使密碼正確）回 `429`，`Retry-After` 為剩餘鎖定秒數；`LoginAttempts` 資料表狀態正確
- [x] `GET /api/auth/me`：未登入回 `401`，登入後正確回傳使用者資料
- [x] `GET /healthz`：回 `200 Healthy`；Docker Compose 的 healthcheck 正確反映在 `docker compose ps`（`healthy`）
- [x] `dotnet build` / Docker image（`--no-cache`）建置皆無錯誤與警告
- [x] nginx：`api` 沒有對外開 port 也能透過 nginx 正常存取所有功能；直接打 `api` 的 port 連不到
- [x] `UseForwardedHeaders`：在 nginx 後面測試登入鎖定，`LoginAttempts` 記錄到的是外部真實來源 IP（Docker gateway），不是 nginx 容器自己的 IP，證明轉發標頭有正確被讀取
- [x] 本機測試「Port 被占用」情境：第二個實例啟動時印出清楚的中文錯誤訊息並正常結束，不是丟原始 stack trace
- [x] JWT 撤銷：登入拿到的 token 在登出前可正常呼叫 `/me`；登出後用**同一個** token 呼叫 `/me` 回 `401`（token 本身被撤銷，不是只清 Cookie）
- [x] 全站 rate limit：短時間內對同一端點打超過 30 次會回 `429`，跟登入鎖定各自獨立運作（分開測試驗證，避免互相干擾誤判）
- [x] Serilog：Docker log 正確顯示結構化格式（`[時間 INF] HTTP GET /healthz responded 200 in Xms` 等），Production 環境下也有請求層級的存取記錄
- [x] `dotnet test Mini-SSO.sln`：16 個單元測試全數通過
- [x] CSRF 相容性：模擬「讀 cookie 值原封不動送回 header」的常見前端慣例（例如 Angular 預設行為），確認可以正常登入/登出，不會撞 `AntiforgeryValidationException`
- [x] nginx `Host` header：確認 `curl .../api/auth/external/google/login` 拿到的 `Location` header 裡 `redirect_uri` 有帶正確 port（`$http_host` 修好後），不再是少 port 的 `http://localhost/signin-google`
- [x] Refresh token：登入後 `/refresh` 可以換到新的 access+refresh token；換過的舊 refresh token 再拿去用會 `401`；登出後舊 refresh token 也會 `401`
- [x] Redis：`TTL` 指令確認撤銷的 access token 黑名單 key 有正確設定到期時間，跟 access token 本身的到期時間一致
- [x] nginx DNS 解析：重建 `api` 容器（換新 IP）後，套用 `resolver` + 變數寫法的 `nginx.conf` 不需要重啟 nginx 也能正常連線（用來取代舊的 `upstream` 靜態解析寫法）

## 安全性備註

- JWT 一律走 `HttpOnly` Cookie，前端 JS 無法讀取，降低 XSS 竊取風險；`SameSite=Lax` 降低 CSRF 風險；非 `Development` 環境一律加 `Secure`，不依個別請求是不是 HTTPS 決定。
- 所有會改變狀態的 POST 端點都額外做了雙提交 Cookie 的 CSRF token 驗證（不只依賴 SameSite）。這個 token 沒有綁定登入狀態，擋得住一般的跨站請求；擋不住「攻擊者已經能在父網域下的某個子站寫入 Cookie」的情況。
- 密碼使用 ASP.NET Core Identity 的 `PasswordHasher`（PBKDF2）。
- 登入端點有帳號＋IP 兩層的暴力破解防護（見「帳號密碼」），而且別人登入成功不會把你的失敗計數歸零。失敗訊息不透露帳號是否存在，回應時間也盡量一致。
- `appsettings.json` 不含任何密鑰或連線字串，正式環境透過環境變數 / secret store 提供（`.env` 已在 `.gitignore`）。`Jwt:Key` 用到範例檔的佔位值會拒絕啟動。注意：git 歷史裡還留著早期提交的本機開發連線字串（`sa`/`sa` 與機器名稱），那不是任何正式環境的密碼，但如果你的本機 SQL Server 真的還在用這組帳密，建議換掉。
- CORS 預設不開放任何網域（`AllowedOrigins` 為空時該 Policy 不允許任何來源），需明確設定才會放行。
- 初始帳號（seed）預設不建立，開啟時必須自己提供通過密碼政策的密碼。本機開發用的 `admin` / `admin123` 只存在於 `appsettings.Development.json`，其他環境不會載入。
- 登出會撤銷 JWT 並作廢整條登入鏈，不是只清 Cookie；重設密碼會讓該帳號所有既有登入失效。
- Refresh token 用完即 rotate（一次性、原子操作），已換掉的 token 被重複使用會讓整條登入鏈作廢；有絕對期限；Redis 裡只存雜湊；Cookie 限縮 `Path=/api/auth` 且不帶 `Domain`（不會送到父網域下的其他子站）。
- 會寄信的端點有「依 IP」與「依收件信箱」兩層限制，避免被拿來轟炸別人的信箱；寄信在背景執行，`/forgot-password` 的回應時間不會因為帳號存不存在而有明顯差異。
- 註冊後超過 24 小時沒驗證信箱的帳號，在別人用同一個帳號名稱／信箱註冊時會讓位，避免有人拿別人的信箱搶註。
- 第三方登入只採用 provider 驗證過的 Email；綁定到未驗證的帳密帳號時會清掉原本的密碼。
- `api` 用只有 `Auth` 資料庫權限的專用帳號連線，不是 `sa`；nginx 與 SQL Server 對外的 port 預設只綁 `127.0.0.1`。
- **仍然存在的取捨**：`GET /api/auth/valid/username` 和註冊時的「Email already in use」本質上會透露帳號／信箱是否存在（註冊體驗需要），只有用限流讓它無法被大量枚舉。`token` Cookie 共用整個父網域是這套 SSO 的設計前提——父網域下任何一個子站被入侵，都拿得到使用者的 access token（最長 `Jwt:ExpireMinutes` 分鐘有效）。預設的 HS256 模式下，要自行驗證 token 的服務都得持有簽章金鑰；要消除這個風險請改用 RS256（`Jwt:PrivateKeyPem`）。其他服務自行驗證 token 時看不到 Redis 裡的撤銷資訊，被撤銷的 access token 在它們那邊要等自然過期。
- 全站 rate limit（應用層 + nginx 層）降低單純流量灌爆/爬蟲對服務的影響，跟登入鎖定分屬不同層次的防護。
- **已知技術債**：`Microsoft.Extensions.Identity.Core` 曾經被誤鎖在 `10.0.9`（.NET 10 版本，跟專案的 `net9.0` 不符），導致發佈到容器後 `Microsoft.AspNetCore.Cryptography.Internal.dll` 版本錯位，任何用到 DataProtection/Antiforgery 的請求都會 500（`MissingMethodException`）。已改回 `9.0.17`；之後升級任何 `Microsoft.*` 套件時要注意版本要跟 `TargetFramework` 一致，不要只挑「最新版」。
