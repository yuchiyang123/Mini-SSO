namespace MiniSSO.Mcp.Data;

public sealed record EndpointInfo(
    string Method,
    string Path,
    string Summary,
    bool RequiresAuth,
    bool RequiresCsrf,
    string Details,
    string? ExampleCurl = null);

public static class EndpointCatalog
{
    public static readonly IReadOnlyList<EndpointInfo> All =
    [
        new("GET", "/api/auth/csrf", "取得 CSRF token",
            RequiresAuth: false, RequiresCsrf: false,
            Details: "回傳 { \"csrfToken\": \"...\" }，同時設定非 HttpOnly 的 XSRF-TOKEN Cookie，值跟回應 body 完全一樣。" +
                     "呼叫任何會改變狀態的 POST 端點（/api/auth、/api/auth/create、/api/auth/logout、/api/auth/refresh）之前都要先呼叫這支，" +
                     "把拿到的值放進後續請求的 X-CSRF-TOKEN header。這個 token 不綁定登入狀態，登入前後可以繼續共用同一個。",
            ExampleCurl: "curl -i -c cookies.txt http://localhost:5274/api/auth/csrf"),

        new("POST", "/api/auth", "帳密登入",
            RequiresAuth: false, RequiresCsrf: true,
            Details: "Body: { \"userName\": \"...\", \"password\": \"...\" }。成功 200 並設定 token（access token）+ refresh_token Cookie。" +
                     "帳號不存在/密碼錯誤回 400（訊息不透露帳號是否存在，避免帳號枚舉）。" +
                     "同一來源 IP 連續失敗 5 次會鎖定 10 分鐘，回 429 並帶 Retry-After header（秒數），鎖定期間即使密碼正確也會被擋，鎖定以 IP 為單位不分帳號。",
            ExampleCurl: "curl -i -b cookies.txt -c cookies.txt -X POST http://localhost:5274/api/auth \\\n" +
                         "  -H \"Content-Type: application/json\" -H \"X-CSRF-TOKEN: <csrfToken>\" \\\n" +
                         "  -d '{\"userName\":\"admin\",\"password\":\"admin123\"}'"),

        new("POST", "/api/auth/create", "註冊新帳號",
            RequiresAuth: false, RequiresCsrf: true,
            Details: "Body: { \"userName\": \"...\", \"password\": \"...\", \"email\": \"...\" }。成功 200。" +
                     "帳號或 email 重複回 400，ProblemDetails 的 errors.UserName 會有錯誤訊息。",
            ExampleCurl: "curl -i -b cookies.txt -c cookies.txt -X POST http://localhost:5274/api/auth/create \\\n" +
                         "  -H \"Content-Type: application/json\" -H \"X-CSRF-TOKEN: <csrfToken>\" \\\n" +
                         "  -d '{\"userName\":\"newuser\",\"password\":\"P@ssw0rd\",\"email\":\"user@example.com\"}'"),

        new("GET", "/api/auth/valid/username", "查詢帳號是否可用",
            RequiresAuth: false, RequiresCsrf: false,
            Details: "Query: ?username=someone。回傳 true/false，true = 可使用（尚未被註冊）。適合拿來做即時輸入檢查（例如註冊表單的 debounce 檢查）。",
            ExampleCurl: "curl \"http://localhost:5274/api/auth/valid/username?username=someone\""),

        new("POST", "/api/auth/logout", "登出",
            RequiresAuth: true, RequiresCsrf: true,
            Details: "需要已登入（帶有效 token Cookie）。成功後會真的撤銷該 JWT（寫進 Redis 黑名單，不是只清 Cookie）以及 refresh token，" +
                     "並清掉 token + refresh_token 兩個 Cookie，回 200。未登入呼叫回 401。",
            ExampleCurl: "curl -i -b cookies.txt -X POST http://localhost:5274/api/auth/logout \\\n" +
                         "  -H \"X-CSRF-TOKEN: <csrfToken>\""),

        new("POST", "/api/auth/refresh", "換發新的 access token（rotate refresh token）",
            RequiresAuth: false, RequiresCsrf: true,
            Details: "不需要手動帶 Authorization，靠 refresh_token Cookie（Path=/api/auth）。成功 200，設定新的 token + refresh_token Cookie，" +
                     "舊的 refresh token 立刻失效（用過即棄，一次性 rotate）。失敗（沒有/已過期/已用過）回 401，此時才需要導去登入頁。" +
                     "同一個 refresh token 被用兩次視為異常，可當作 token 外洩的偵測信號。" +
                     "建議做法：任何 [Authorize] 端點收到 401 時先呼叫這支，成功就把原本的請求重打一次，失敗才導去登入頁。",
            ExampleCurl: "curl -i -b cookies.txt -c cookies.txt -X POST http://localhost:5274/api/auth/refresh \\\n" +
                         "  -H \"X-CSRF-TOKEN: <csrfToken>\""),

        new("GET", "/api/auth/me", "取得目前登入者資訊",
            RequiresAuth: true, RequiresCsrf: false,
            Details: "已登入回 200：{ userId, userName, email, hasPassword, linkedProviders[] }。未登入（沒有有效 token Cookie）回 401。" +
                     "hasPassword=false 代表這是純 SSO 帳號（沒設密碼）。linkedProviders 是已綁定的第三方登入清單。" +
                     "前端進站時常見用法：先呼叫這支，200 就直接渲染使用者資料，401 就導去登入頁。",
            ExampleCurl: "curl -i -b cookies.txt http://localhost:5274/api/auth/me"),

        new("GET", "/api/auth/external/{provider}/login", "觸發第三方登入（google / github）",
            RequiresAuth: false, RequiresCsrf: false,
            Details: "不是 fetch/AJAX 呼叫，是整頁導向：<a href=\"...\">。流程：使用者點擊 → 導向 provider 授權頁 → 使用者同意 → " +
                     "provider 導回內建 callback（/signin-google、/signin-github）→ 導向 /api/auth/external/{provider}/callback → " +
                     "設定 token+refresh_token Cookie → 導向 Frontend:RedirectUrl 設定的網址，登入狀態已在 Cookie 裡，前端不用解析網址參數。" +
                     "若該 provider 尚未設定 ClientId/ClientSecret，會回 503（純文字），完全不會註冊進 Authentication 中介層。"),

        new("GET", "/api/auth/external/{provider}/callback", "第三方登入回呼",
            RequiresAuth: false, RequiresCsrf: false,
            Details: "供 provider 導回用，前端不用手動呼叫。已有對應 UserLogin → 直接登入；沒有但 email 已存在 → 綁定既有帳號；" +
                     "都沒有 → 建立新使用者（PasswordHash=null）+ 新的 UserLogin。"),

        new("GET", "/healthz", "健康檢查",
            RequiresAuth: false, RequiresCsrf: false,
            Details: "含資料庫連線檢查，供 Docker/K8s 等 orchestrator 使用，回 200 Healthy。",
            ExampleCurl: "curl -i http://localhost:5274/healthz"),
    ];

    public static EndpointInfo? Find(string pathOrKeyword)
    {
        var needle = pathOrKeyword.Trim();
        return All.FirstOrDefault(e =>
                   string.Equals(e.Path, needle, StringComparison.OrdinalIgnoreCase))
               ?? All.FirstOrDefault(e =>
                   e.Path.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                   e.Summary.Contains(needle, StringComparison.OrdinalIgnoreCase));
    }
}
