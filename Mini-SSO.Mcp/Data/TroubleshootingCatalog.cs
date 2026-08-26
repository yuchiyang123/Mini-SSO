namespace MiniSSO.Mcp.Data;

public sealed record TroubleshootingEntry(
    string Symptom,
    string[] Keywords,
    string Cause,
    string Fix);

public static class TroubleshootingCatalog
{
    public static readonly IReadOnlyList<TroubleshootingEntry> All =
    [
        new(
            Symptom: "fetch 一直失敗，瀏覽器 Console 出現 CORS 錯誤",
            Keywords: ["cors", "跨網域", "access-control-allow-origin", "blocked by cors policy"],
            Cause: "前端網域沒有加進後端的 Cors:AllowedOrigins 白名單。CORS 預設不開放任何網域，未設定時該 Policy 不允許任何來源。",
            Fix: "把前端網域加進環境變數 CORS_ALLOWED_ORIGINS（對應 Cors:AllowedOrigins），可用逗號分隔多個網域，然後重啟服務。"),

        new(
            Symptom: "登入 API 回 200，但緊接著呼叫下一支 API 卻回 401",
            Keywords: ["401", "登入後", "cookie 沒帶", "credentials"],
            Cause: "fetch/axios 沒帶 credentials: 'include'（fetch）或 withCredentials: true（axios），瀏覽器不會送出/接收 HttpOnly 的 token Cookie。",
            Fix: "所有呼叫本 API 的請求都要加上 credentials: 'include'（fetch）或 withCredentials: true（axios），不只登入那一支，之後所有需要登入態的請求都要加。"),

        new(
            Symptom: "點擊 Google/GitHub 登入後顯示 redirect_uri_mismatch",
            Keywords: ["redirect_uri_mismatch", "google 登入失敗", "github 登入失敗", "oauth"],
            Cause: "Google Cloud Console / GitHub OAuth App 裡登記的 callback URL，跟後端實際對外網址（含 port）不一致。",
            Fix: "Google 填 http(s)://<host:port>/signin-google，GitHub 填 http(s)://<host:port>/signin-github，" +
                 "一定要跟實際部署網址完全一致（含 port）。若在 nginx 後面，記得檢查 nginx.conf 的 proxy_set_header Host 是否用 $http_host（不能用 $host，" +
                 "$host 不含 port），可以直接 curl /api/auth/external/google/login 看 Location header 裡的 redirect_uri 確認。"),

        new(
            Symptom: "點擊第三方登入後端直接回 503",
            Keywords: ["503", "service unavailable", "google 503", "github 503"],
            Cause: "該 provider（Google 或 GitHub）尚未設定 ClientId/ClientSecret，Program.cs 就不會把它註冊進 Authentication 中介層。",
            Fix: "這是刻意設計（不會讓整個服務掛掉），前端可用 503 判斷「此登入方式尚未開放」並隱藏/停用對應按鈕。" +
                 "若要開放，設定 Authentication__Google__ClientId/ClientSecret 或 Authentication__GitHub__ClientId/ClientSecret 後重啟。"),

        new(
            Symptom: "POST /api/auth、/create、/logout、/refresh 回 400，訊息是 CSRF 相關（Invalid CSRF Token）",
            Keywords: ["csrf", "400", "invalid csrf token", "x-csrf-token"],
            Cause: "沒帶 X-CSRF-TOKEN header、沒先呼叫 GET /api/auth/csrf，或是 header 的值跟 XSRF-TOKEN cookie 的值對不起來（規則是兩者必須完全相等，Ordinal 字串比對）。",
            Fix: "呼叫這幾支之前一定要先呼叫 GET /api/auth/csrf 拿 csrfToken，放進 X-CSRF-TOKEN header。也可以直接讀 document.cookie 裡的 " +
                 "XSRF-TOKEN 值當 header 用（跟回應 body 的 csrfToken 完全一樣）。這個 token 不綁登入狀態，登入前後可以共用同一個，不用重拿。"),

        new(
            Symptom: "登入回 429 Too Many Requests",
            Keywords: ["429", "登入鎖定", "too many requests", "retry-after", "brute force"],
            Cause: "同一來源 IP 連續登入失敗 5 次，觸發 10 分鐘鎖定（防暴力破解），鎖定是以 IP 為單位、不分帳號，鎖定期間即使密碼正確也會被擋。",
            Fix: "讀回應的 Retry-After header（秒數）顯示給使用者「請於 X 秒後再試」。這是預期行為不是 bug；若要調整次數/時間需改後端設定。"),

        new(
            Symptom: "短時間內大量請求後開始回 429，但不是登入端點/沒有連續密碼錯誤",
            Keywords: ["429", "rate limit", "流量限制", "全站限流"],
            Cause: "全站流量保護（跟登入鎖定是不同機制）：應用層每 10 秒/每 IP 最多 30 個請求，nginx 層另外每秒 20 個/可爆發到 40 個，兩層各自獨立。",
            Fix: "這是防單純流量灌爆/爬蟲，稍等一下就會恢復。若前端有輪詢或並發請求模式觸發到這個限制，考慮降低頻率或做 debounce。"),

        new(
            Symptom: "POST /api/auth/refresh 一直回 401",
            Keywords: ["refresh 401", "refresh token 過期", "refresh token 失效"],
            Cause: "refresh token 已經被用過一次（一次性 rotate 機制，用過即失效）、已過期，或使用者已登出。",
            Fix: "這種情況應該導去登入頁重新登入，不要重試同一個 refresh token。若同一個 refresh token 被用了兩次，可能代表 token 被偷，" +
                 "值得記錄下來當異常信號。"),

        new(
            Symptom: "Antiforgery / CSRF 撞到 AntiforgeryValidationException: The cookie token and the request token were swapped",
            Keywords: ["antiforgeryvalidationexception", "swapped", "iantiforgery"],
            Cause: "這是舊版設計的坑：ASP.NET Core 內建 IAntiforgery 的 cookie 值跟 header 值是故意設計成不同（配對驗證，不是字串相等），" +
                 "跟大多數前端框架的慣例（例如 Angular HttpClientXsrfModule：讀 cookie 原封不動送回 header）對不上。",
            Fix: "Mini-SSO 目前已經換成簡易版雙提交 Cookie（X-CSRF-TOKEN header 值 == XSRF-TOKEN cookie 值，字串完全相等），不會再撞到這個例外。" +
                 "若你在別的專案還遇到這個例外，代表對方還在用 ASP.NET Core 內建 IAntiforgery，做法不同，不能直接套用本專案的前端串接程式碼。"),

        new(
            Symptom: "SSO 登入一直失敗，Location header 裡 redirect_uri 少了 port",
            Keywords: ["少 port", "nginx host header", "$host", "$http_host"],
            Cause: "nginx.conf 的 proxy_set_header Host 用了 $host（不含 port）而不是 $http_host，導致後端算出來的 OAuth redirect_uri 變成 http://localhost/signin-google，跟 Google/GitHub 後台登記的網址（含 port）對不起來。",
            Fix: "nginx.conf 裡 proxy_set_header Host 一定要用 $http_host。改完要 docker compose restart nginx。"),

        new(
            Symptom: "重建 api 容器後 nginx 502 Bad Gateway，log 顯示 connect() failed (111: Connection refused)",
            Keywords: ["502", "bad gateway", "connection refused", "nginx upstream", "dns"],
            Cause: "nginx 用 upstream { server api:8080; } 搭配 proxy_pass http://xxx; 這種寫法只會在 nginx 啟動當下解析一次 IP 並快取住。" +
                 "單獨重建 api 容器會換一個新的內部 IP，但 nginx 沒重啟還在打舊 IP。",
            Fix: "改用 resolver 127.0.0.11 valid=10s;（Docker 內建 DNS）搭配變數寫法 set $api_upstream http://api:8080; proxy_pass $api_upstream; " +
                 "讓 nginx 每次請求都重新解析。重建 api 容器後記得確認 nginx 是否還連得上；若改的是 nginx.conf 本身則一定要 docker compose restart nginx。"),

        new(
            Symptom: "啟動時噴一堆看不懂的 .NET stack trace / IOException / AddressInUseException",
            Keywords: ["address already in use", "port 被占用", "bind", "addressinuseexception"],
            Cause: "設定的 Port 已經被其他程式占用。",
            Fix: "服務本身已經包了 try/catch，會印出清楚的中文錯誤訊息並以非 0 結束碼結束，不是丟原始 stack trace。" +
                 "換一個 Port（環境變數 ASPNETCORE_HTTP_PORTS，或 ASPNETCORE_URLS / --urls）即可。Docker Compose 場景下 api 不對外開 port，" +
                 "若是 nginx 對外 port 衝突（例如落在 Windows 系統保留通訊埠範圍）會是 Docker 自己回報 bind 失敗，可用 " +
                 "netsh interface ipv4 show excludedportrange protocol=tcp 檢查，換一個 docker-compose.yml 裡 nginx.ports 的對外 port 即可。"),

        new(
            Symptom: "部署到容器後任何用到 DataProtection/Antiforgery 的請求都 500，錯誤是 MissingMethodException",
            Keywords: ["missingmethodexception", "dataprotection", "cryptography.internal", "版本錯位"],
            Cause: "已知技術債：Microsoft.Extensions.Identity.Core 曾被鎖在 10.0.9（.NET 10 版本），跟專案的 net9.0 不符，" +
                 "導致 Microsoft.AspNetCore.Cryptography.Internal.dll 版本錯位。",
            Fix: "已改回 9.0.17（跟 TargetFramework 一致）。之後升級任何 Microsoft.* 套件時，版本要跟 TargetFramework 對齊，不要只挑「最新版」。"),

        new(
            Symptom: "註冊時帳號沒重複，卻被誤報成「帳號已被使用」",
            Keywords: ["註冊", "帳號已被使用", "email 重複", "create 400"],
            Cause: "舊版 bug：email 重複時被誤報成 UserName 已被使用的錯誤訊息（已在後續版本修正，見 commit c539444）。",
            Fix: "確認目前程式版本是否已包含該修正；若沿用舊版程式碼，需檢查 AuthService 註冊邏輯裡 email 重複跟 username 重複要回傳各自對應的錯誤訊息。"),
    ];

    public static IReadOnlyList<TroubleshootingEntry> Search(string symptom)
    {
        var needle = symptom.Trim();
        if (needle.Length == 0)
        {
            return All;
        }

        var lowered = needle.ToLowerInvariant();
        return All
            .Where(e =>
                e.Symptom.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                e.Cause.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                e.Keywords.Any(k => lowered.Contains(k, StringComparison.OrdinalIgnoreCase) ||
                                     k.Contains(lowered, StringComparison.OrdinalIgnoreCase)))
            .ToList();
    }
}
