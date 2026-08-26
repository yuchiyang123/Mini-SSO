namespace MiniSSO.Mcp.Data;

public static class SnippetGenerator
{
    public static readonly string[] SupportedFlows =
        ["login", "register", "logout", "refresh", "me", "external_login"];

    public static readonly string[] SupportedLanguages =
        ["javascript-fetch", "axios", "csharp", "python"];

    public static string Generate(string flow, string language, string apiBase = "http://localhost:5274")
    {
        var normalizedFlow = flow.Trim().ToLowerInvariant().Replace("-", "_");
        var normalizedLang = language.Trim().ToLowerInvariant().Replace("_", "-");

        return (normalizedFlow, normalizedLang) switch
        {
            ("login", "javascript-fetch") => LoginJsFetch(apiBase),
            ("login", "axios") => LoginAxios(apiBase),
            ("login", "csharp") => LoginCSharp(apiBase),
            ("login", "python") => LoginPython(apiBase),

            ("register", "javascript-fetch") => RegisterJsFetch(apiBase),
            ("register", "axios") => RegisterAxios(apiBase),
            ("register", "csharp") => RegisterCSharp(apiBase),
            ("register", "python") => RegisterPython(apiBase),

            ("logout", "javascript-fetch") => LogoutJsFetch(apiBase),
            ("logout", "axios") => LogoutAxios(apiBase),
            ("logout", "csharp") => LogoutCSharp(apiBase),
            ("logout", "python") => LogoutPython(apiBase),

            ("refresh", "javascript-fetch") => RefreshJsFetch(apiBase),
            ("refresh", "axios") => RefreshAxios(apiBase),
            ("refresh", "csharp") => RefreshCSharp(apiBase),
            ("refresh", "python") => RefreshPython(apiBase),

            ("me", "javascript-fetch") => MeJsFetch(apiBase),
            ("me", "axios") => MeAxios(apiBase),
            ("me", "csharp") => MeCSharp(apiBase),
            ("me", "python") => MePython(apiBase),

            ("external_login", _) => ExternalLogin(apiBase),

            _ => $"不支援的組合：flow=\"{flow}\", language=\"{language}\"。\n" +
                 $"支援的 flow：{string.Join(", ", SupportedFlows)}\n" +
                 $"支援的 language：{string.Join(", ", SupportedLanguages)}",
        };
    }

    private static string LoginJsFetch(string apiBase) => $$"""
        // 帳密登入：先拿 CSRF token，再帶著它登入。之後所有請求都要帶 credentials: 'include'。
        async function getCsrfToken() {
          const res = await fetch(`{{apiBase}}/api/auth/csrf`, {{'{'}} credentials: 'include' {{'}'}});
          const { csrfToken } = await res.json();
          return csrfToken;
        }

        async function login(userName, password) {
          const csrfToken = await getCsrfToken();
          const res = await fetch(`{{apiBase}}/api/auth`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrfToken },
            credentials: 'include',
            body: JSON.stringify({ userName, password }),
          });
          if (res.status === 429) {
            const retryAfter = res.headers.get('Retry-After');
            throw new Error(`登入失敗次數過多，請於 ${retryAfter} 秒後再試`);
          }
          if (!res.ok) {
            throw new Error('登入失敗，請確認帳號密碼');
          }
          // 成功：token / refresh_token 已經以 HttpOnly Cookie 設定好，不用自己存
        }
        """;

    private static string LoginAxios(string apiBase) => $$"""
        // 帳密登入（axios）：記得全域或個別請求都要帶 withCredentials: true。
        import axios from 'axios';

        const api = axios.create({ baseURL: '{{apiBase}}', withCredentials: true });

        async function login(userName, password) {
          const { data } = await api.get('/api/auth/csrf');
          try {
            await api.post('/api/auth', { userName, password }, {
              headers: { 'X-CSRF-TOKEN': data.csrfToken },
            });
          } catch (err) {
            if (err.response?.status === 429) {
              const retryAfter = err.response.headers['retry-after'];
              throw new Error(`登入失敗次數過多，請於 ${retryAfter} 秒後再試`);
            }
            throw new Error('登入失敗，請確認帳號密碼');
          }
        }
        """;

    private static string LoginCSharp(string apiBase) => $$"""
        // 帳密登入（HttpClient，需搭配 CookieContainer 才能自動保存/攜帶 Cookie）
        var handler = new HttpClientHandler { CookieContainer = new CookieContainer() };
        var client = new HttpClient(handler) { BaseAddress = new Uri("{{apiBase}}") };

        var csrfResp = await client.GetFromJsonAsync<CsrfResponse>("/api/auth/csrf");

        var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth")
        {
            Content = JsonContent.Create(new { userName, password }),
        };
        request.Headers.Add("X-CSRF-TOKEN", csrfResp!.CsrfToken);

        var response = await client.SendAsync(request);
        if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            var retryAfter = response.Headers.RetryAfter?.Delta;
            throw new Exception($"登入失敗次數過多，請於 {retryAfter} 後再試");
        }
        response.EnsureSuccessStatusCode();
        // token / refresh_token Cookie 已存在 handler.CookieContainer 裡，後續請求用同一個 client 即可

        record CsrfResponse(string CsrfToken);
        """;

    private static string LoginPython(string apiBase) => $$"""
        # 帳密登入（requests，用 Session 自動保存/攜帶 Cookie）
        import requests

        session = requests.Session()
        API_BASE = "{{apiBase}}"

        def login(user_name: str, password: str):
            csrf_token = session.get(f"{API_BASE}/api/auth/csrf").json()["csrfToken"]
            resp = session.post(
                f"{API_BASE}/api/auth",
                json={"userName": user_name, "password": password},
                headers={"X-CSRF-TOKEN": csrf_token},
            )
            if resp.status_code == 429:
                retry_after = resp.headers.get("Retry-After")
                raise Exception(f"登入失敗次數過多，請於 {retry_after} 秒後再試")
            resp.raise_for_status()
            # token / refresh_token Cookie 已存在 session.cookies 裡
        """;

    private static string RegisterJsFetch(string apiBase) => $$"""
        // 註冊：同樣需要先拿 CSRF token。
        async function register(userName, password, email) {
          const csrfRes = await fetch(`{{apiBase}}/api/auth/csrf`, { credentials: 'include' });
          const { csrfToken } = await csrfRes.json();

          const res = await fetch(`{{apiBase}}/api/auth/create`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrfToken },
            credentials: 'include',
            body: JSON.stringify({ userName, password, email }),
          });
          if (!res.ok) {
            const problem = await res.json();
            // problem.errors.UserName 會有錯誤訊息（例如帳號或 email 重複）
            throw new Error(problem.errors?.UserName?.[0] ?? '註冊失敗');
          }
        }
        """;

    private static string RegisterAxios(string apiBase) => $$"""
        import axios from 'axios';
        const api = axios.create({ baseURL: '{{apiBase}}', withCredentials: true });

        async function register(userName, password, email) {
          const { data } = await api.get('/api/auth/csrf');
          try {
            await api.post('/api/auth/create', { userName, password, email }, {
              headers: { 'X-CSRF-TOKEN': data.csrfToken },
            });
          } catch (err) {
            const msg = err.response?.data?.errors?.UserName?.[0] ?? '註冊失敗';
            throw new Error(msg);
          }
        }
        """;

    private static string RegisterCSharp(string apiBase) => $$"""
        var handler = new HttpClientHandler { CookieContainer = new CookieContainer() };
        var client = new HttpClient(handler) { BaseAddress = new Uri("{{apiBase}}") };

        var csrfResp = await client.GetFromJsonAsync<CsrfResponse>("/api/auth/csrf");

        var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/create")
        {
            Content = JsonContent.Create(new { userName, password, email }),
        };
        request.Headers.Add("X-CSRF-TOKEN", csrfResp!.CsrfToken);

        var response = await client.SendAsync(request);
        if (!response.IsSuccessStatusCode)
        {
            var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
            // problem.errors.UserName 會有錯誤訊息（例如帳號或 email 重複）
        }

        record CsrfResponse(string CsrfToken);
        """;

    private static string RegisterPython(string apiBase) => $$"""
        import requests

        session = requests.Session()
        API_BASE = "{{apiBase}}"

        def register(user_name: str, password: str, email: str):
            csrf_token = session.get(f"{API_BASE}/api/auth/csrf").json()["csrfToken"]
            resp = session.post(
                f"{API_BASE}/api/auth/create",
                json={"userName": user_name, "password": password, "email": email},
                headers={"X-CSRF-TOKEN": csrf_token},
            )
            if not resp.ok:
                errors = resp.json().get("errors", {})
                raise Exception(errors.get("UserName", ["註冊失敗"])[0])
        """;

    private static string LogoutJsFetch(string apiBase) => $$"""
        // 登出：CSRF token 可以跟登入前用的是同一個，不用重拿。
        async function logout() {
          const csrfRes = await fetch(`{{apiBase}}/api/auth/csrf`, { credentials: 'include' });
          const { csrfToken } = await csrfRes.json();

          await fetch(`{{apiBase}}/api/auth/logout`, {
            method: 'POST',
            headers: { 'X-CSRF-TOKEN': csrfToken },
            credentials: 'include',
          });
          // 後端會撤銷 JWT + refresh token（不是只清 Cookie），並清掉兩個 Cookie
        }
        """;

    private static string LogoutAxios(string apiBase) => $$"""
        import axios from 'axios';
        const api = axios.create({ baseURL: '{{apiBase}}', withCredentials: true });

        async function logout() {
          const { data } = await api.get('/api/auth/csrf');
          await api.post('/api/auth/logout', null, {
            headers: { 'X-CSRF-TOKEN': data.csrfToken },
          });
        }
        """;

    private static string LogoutCSharp(string apiBase) => $$"""
        // 假設 client 是登入時用的同一個 HttpClient（沿用同一個 CookieContainer）
        var csrfResp = await client.GetFromJsonAsync<CsrfResponse>("/api/auth/csrf");

        var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/logout");
        request.Headers.Add("X-CSRF-TOKEN", csrfResp!.CsrfToken);

        var response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode(); // 未登入會是 401

        record CsrfResponse(string CsrfToken);
        """;

    private static string LogoutPython(string apiBase) => $$"""
        import requests

        # 假設 session 是登入時用的同一個 requests.Session()
        API_BASE = "{{apiBase}}"

        def logout(session: requests.Session):
            csrf_token = session.get(f"{API_BASE}/api/auth/csrf").json()["csrfToken"]
            resp = session.post(
                f"{API_BASE}/api/auth/logout",
                headers={"X-CSRF-TOKEN": csrf_token},
            )
            resp.raise_for_status()  # 未登入會是 401
        """;

    private static string RefreshJsFetch(string apiBase) => $$"""
        // 建議搭配一個「帶自動 refresh 的 fetch wrapper」：401 時先試著 refresh 再重打一次。
        async function refreshAccessToken() {
          const csrfRes = await fetch(`{{apiBase}}/api/auth/csrf`, { credentials: 'include' });
          const { csrfToken } = await csrfRes.json();
          const res = await fetch(`{{apiBase}}/api/auth/refresh`, {
            method: 'POST',
            headers: { 'X-CSRF-TOKEN': csrfToken },
            credentials: 'include',
          });
          return res.ok; // false 代表 refresh token 已過期/用過/使用者已登出，要導去登入頁
        }

        async function authorizedFetch(url, options = {}) {
          let res = await fetch(url, { ...options, credentials: 'include' });
          if (res.status === 401 && (await refreshAccessToken())) {
            res = await fetch(url, { ...options, credentials: 'include' }); // 重打一次
          }
          return res;
        }
        """;

    private static string RefreshAxios(string apiBase) => $$"""
        import axios from 'axios';
        const api = axios.create({ baseURL: '{{apiBase}}', withCredentials: true });

        async function refreshAccessToken() {
          const { data } = await api.get('/api/auth/csrf');
          try {
            await api.post('/api/auth/refresh', null, { headers: { 'X-CSRF-TOKEN': data.csrfToken } });
            return true;
          } catch {
            return false; // 導去登入頁
          }
        }

        // 用 axios interceptor 掛在 401 上，達到跟 fetch 版一樣「401 先 refresh 再重打一次」的效果
        api.interceptors.response.use(
          (res) => res,
          async (error) => {
            if (error.response?.status === 401 && !error.config._retried) {
              error.config._retried = true;
              if (await refreshAccessToken()) return api.request(error.config);
            }
            throw error;
          }
        );
        """;

    private static string RefreshCSharp(string apiBase) => $$"""
        async Task<bool> RefreshAccessTokenAsync(HttpClient client)
        {
            var csrfResp = await client.GetFromJsonAsync<CsrfResponse>("/api/auth/refresh".Replace("refresh", "csrf"));
            var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/refresh");
            request.Headers.Add("X-CSRF-TOKEN", csrfResp!.CsrfToken);
            var response = await client.SendAsync(request);
            return response.IsSuccessStatusCode; // false 代表要導去登入頁
        }

        record CsrfResponse(string CsrfToken);
        """;

    private static string RefreshPython(string apiBase) => $$"""
        import requests

        API_BASE = "{{apiBase}}"

        def refresh_access_token(session: requests.Session) -> bool:
            csrf_token = session.get(f"{API_BASE}/api/auth/csrf").json()["csrfToken"]
            resp = session.post(
                f"{API_BASE}/api/auth/refresh",
                headers={"X-CSRF-TOKEN": csrf_token},
            )
            return resp.ok  # False 代表 refresh token 已過期/用過/使用者已登出，要導去登入頁
        """;

    private static string MeJsFetch(string apiBase) => $$"""
        // 進站時判斷是否已登入，不需要 CSRF token（GET 端點）。
        async function getCurrentUser() {
          const res = await fetch(`{{apiBase}}/api/auth/me`, { credentials: 'include' });
          if (res.ok) {
            return await res.json(); // { userId, userName, email, hasPassword, linkedProviders }
          }
          return null; // 401，導去登入頁
        }
        """;

    private static string MeAxios(string apiBase) => $$"""
        import axios from 'axios';
        const api = axios.create({ baseURL: '{{apiBase}}', withCredentials: true });

        async function getCurrentUser() {
          try {
            const { data } = await api.get('/api/auth/me');
            return data;
          } catch {
            return null; // 401，導去登入頁
          }
        }
        """;

    private static string MeCSharp(string apiBase) => $$"""
        var response = await client.GetAsync("/api/auth/me");
        if (response.StatusCode == HttpStatusCode.OK)
        {
            var me = await response.Content.ReadFromJsonAsync<CurrentUser>();
        }
        // 401 -> 導去登入頁

        record CurrentUser(string UserId, string UserName, string Email, bool HasPassword, string[] LinkedProviders);
        """;

    private static string MePython(string apiBase) => $$"""
        import requests

        API_BASE = "{{apiBase}}"

        def get_current_user(session: requests.Session):
            resp = session.get(f"{API_BASE}/api/auth/me")
            if resp.ok:
                return resp.json()  # userId / userName / email / hasPassword / linkedProviders
            return None  # 401，導去登入頁
        """;

    private static string ExternalLogin(string apiBase) => $$"""
        <!-- 第三方登入不是 AJAX 呼叫，是整頁導向，跟一般網站「用 Google 登入」按鈕一樣 -->
        <a href="{{apiBase}}/api/auth/external/google/login">使用 Google 登入</a>
        <a href="{{apiBase}}/api/auth/external/github/login">使用 GitHub 登入</a>

        <script>
          // 或用 JS 導頁
          function loginWithGoogle() {
            window.location.href = '{{apiBase}}/api/auth/external/google/login';
          }
        </script>

        <!--
          流程：使用者點擊 -> 導向後端 -> 導向 Google/GitHub 授權頁 -> 使用者同意
          -> 導回後端 callback（前端不用處理）-> 後端設定 token+refresh_token Cookie
          -> 導向 Frontend:RedirectUrl（例如 http://localhost:3000/sso/callback）
          在該頁面時使用者已經登入完成，直接呼叫 /api/auth/me 或其他 API 即可，網址上不會有 code/token 參數要解析。
          若該 provider 尚未設定金鑰，點擊連結會收到 503（純文字），可用來判斷要不要隱藏對應按鈕。
        -->
        """;
}
