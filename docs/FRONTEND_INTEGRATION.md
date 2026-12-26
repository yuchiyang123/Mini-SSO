# 前端串接指南

Mini-SSO 是純後端 API（ASP.NET Core，無內建畫面），前端需要自己實作登入頁與呼叫下列 API。所有登入狀態都是透過 **HttpOnly Cookie** 保存的 JWT，前端**拿不到、也不需要拿到** token 本身。

## 基本原則

- 所有登入方式（帳密 / Google / GitHub）成功後，後端都會在回應中設定名為 `token` 的 `HttpOnly` Cookie。前端 JS 讀不到這個 Cookie（這是刻意設計，防 XSS 竊取 token），但瀏覽器會自動在後續請求帶上它。
- 因此前端呼叫本 API 時，**一定要帶上 `credentials: 'include'`**（fetch）或 `withCredentials: true`（axios），否則瀏覽器不會送出/接收 Cookie。
- 後端需要在 `Cors:AllowedOrigins`（或部署時的 `CORS_ALLOWED_ORIGINS` 環境變數）加入你的前端網域，否則瀏覽器會擋下跨網域請求。CORS 設定支援多個網域，用逗號分隔。
- 呼叫需要登入的端點（例如 `/api/auth/me`）時不需要手動加 `Authorization: Bearer ...` header，Cookie 會自動帶上。
- 所有 `POST` 端點（登入、註冊、登出、refresh、忘記密碼……）都需要 **CSRF token**，見下方「CSRF 保護」章節，不然會收到 `400`。
- `token` Cookie 是 `SameSite=Lax`。**正式環境一律加 `Secure`**，也就是前端跟 API 都必須走 HTTPS，否則瀏覽器不會存這顆 Cookie（表現出來就是「登入回 200，但下一支 API 還是 401」）。本機開發（後端跑在 `Development` 環境，或用 `localhost`）不受影響。
- 密碼規則：8～128 碼、至少包含一個英文字母、不能是常見密碼（例如 `password1`、`P@ssw0rd`）、不能跟帳號一樣。不符合時註冊與重設密碼會回 `400`，`errors.Password` 裡有原因，前端的提示文字請以這個為準。

## CSRF 保護

後端用**簡易版雙提交 Cookie**模式做 CSRF 防護：呼叫任何 `POST` 端點之前，都要先呼叫：

```
GET /api/auth/csrf
```
回傳 `{ "csrfToken": "..." }`，同時會設定一個非 HttpOnly 的 `XSRF-TOKEN` Cookie（前端 JS 可以讀到，值跟回應 body 的 `csrfToken` 完全一樣）。接著把這個值放進後續請求的 `X-CSRF-TOKEN` header：

```js
async function getCsrfToken() {
  const res = await fetch(`${API_BASE}/api/auth/csrf`, { credentials: 'include' });
  const { csrfToken } = await res.json();
  return csrfToken;
}

const csrfToken = await getCsrfToken();
await fetch(`${API_BASE}/api/auth`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrfToken },
  credentials: 'include',
  body: JSON.stringify({ userName, password }),
});
```

驗證規則就是**`X-CSRF-TOKEN` header 的值要跟 `XSRF-TOKEN` cookie 的值完全相等**，沒有其他隱藏邏輯——所以你也可以直接讀 `document.cookie` 裡的 `XSRF-TOKEN` 值來當 header 用，效果一樣（很多前端框架，例如 Angular 的 `HttpClientXsrfModule`，預設就是這樣做的）：

```js
function getCookie(name) {
  return document.cookie.split('; ').find(row => row.startsWith(name + '='))?.split('=')[1];
}
// 等效寫法：headers: { 'X-CSRF-TOKEN': getCookie('XSRF-TOKEN') }
```

這個 token **不綁定登入狀態**，登入/登出前後都可以繼續用同一個，不需要在登入後重新呼叫 `/api/auth/csrf`。

若沒帶 token、或 header 跟 cookie 對不上，會收到 `400 Bad Request`（`title: "Invalid CSRF Token"`）。

## API 一覽

Base URL 以你部署的網址為準（本機開發預設 `http://localhost:5274`，Docker 部署預設 `http://localhost:12080`）。

### 帳密登入

```
POST /api/auth
Content-Type: application/json
X-CSRF-TOKEN: <從 /api/auth/csrf 拿到的 token>

{ "userName": "someone", "password": "Tr1cky-Horse-42" }
```
- 成功：`200 OK`，並設定 `token` Cookie。
- 失敗（帳號不存在/密碼錯誤）：`400 Bad Request`。
- **登入失敗太多次會被鎖定 10 分鐘**：回傳 `429 Too Many Requests`，並帶 `Retry-After`（秒數）header，`detail` 訊息會告訴使用者還要等多久。就算密碼正確，鎖定期間一樣會被擋。有兩種情況會觸發：
  - **同一個帳號** 10 分鐘內密碼錯 5 次（不管是從哪個裝置、哪個網路打的）。
  - **同一個來源 IP** 10 分鐘內失敗 20 次（不管試的是哪些帳號）。
  
  被鎖的使用者仍然可以用 Google / GitHub 登入，或走「忘記密碼」——重設密碼成功會立刻解鎖。建議在 429 的畫面上直接放這兩個入口。

```js
const csrfToken = await getCsrfToken();
const res = await fetch(`${API_BASE}/api/auth`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrfToken },
  credentials: 'include',
  body: JSON.stringify({ userName, password }),
});
if (res.status === 429) {
  const retryAfter = res.headers.get('Retry-After'); // 秒數
  // 顯示「登入失敗次數過多，請於 X 秒後再試」
}
```

### 註冊

```
POST /api/auth/create
Content-Type: application/json
X-CSRF-TOKEN: <從 /api/auth/csrf 拿到的 token>

{ "userName": "newuser", "password": "Tr1cky-Horse-42", "email": "user@example.com" }
```
- 成功：`200 OK`。
- 帳號重複：`400 Bad Request`，回傳 `ProblemDetails`，`errors.UserName` 會有錯誤訊息（`{ "errors": { "UserName": ["Username already exists."] } }`）。
- 密碼不符合規則：`400 Bad Request`，`errors.Password` 會有原因。
- 欄位格式不對（Email 格式錯、帳號超過 100 字或前後有空白）：`400 Bad Request`。
- 這支會寄驗證信，所以**同一個 IP 10 分鐘內只能呼叫 3 次**（跟重寄驗證碼、忘記密碼共用額度），超過回 `429`。同一個信箱 60 秒內也只會寄一封。

### 帳號是否已被使用

```
GET /api/auth/valid/username?username=someone
```
回傳 `true`/`false`（`true` = 可使用，`false` = 已被註冊）。適合拿來做即時輸入檢查，但**請加 debounce**（例如停止輸入 300～500ms 後才查）：這支同一個 IP 每分鐘最多 30 次，每打一個字就查一次很快會收到 `429`。

### 登出

```
POST /api/auth/logout
X-CSRF-TOKEN: <從 /api/auth/csrf 拿到的 token>
```
**不需要有效的 access token**——只要瀏覽器還帶著登入相關的 Cookie（哪怕 access token 已經過期），就會把這次登入整個作廢並清掉 Cookie，回 `200 OK`。完全沒登入時呼叫也是回 `200 OK`（舊版會回 `401`，前端如果有針對登出的 `401` 做特殊處理可以拿掉）。

要把**所有裝置**一起登出（例如「我的帳號可能被盜用」的按鈕）：

```
POST /api/auth/logout-all
X-CSRF-TOKEN: <從 /api/auth/csrf 拿到的 token>
```
需要已登入（沒登入回 `401`）。成功後這個帳號在每一台裝置上的登入都會失效，包含目前這一台。使用者重設密碼成功時後端也會自動做同樣的事。

```js
const csrfToken = await getCsrfToken(); // 跟登入前用的可以是同一個，不用重拿
await fetch(`${API_BASE}/api/auth/logout`, {
  method: 'POST',
  headers: { 'X-CSRF-TOKEN': csrfToken },
  credentials: 'include',
});
```

### 換發新的 access token（refresh）

登入（帳密或 SSO）成功後，後端除了 `token`（access token，短效，預設 60 分鐘過期）Cookie，還會多發一個 `sso_refresh` Cookie（`HttpOnly`，只在呼叫 `/api/auth/*` 底下的端點時會被送出）。access token 過期後，不用叫使用者重新輸入帳密，呼叫這支就能換一組新的：

```
POST /api/auth/refresh
X-CSRF-TOKEN: <從 /api/auth/csrf 拿到的 token>
```
- 成功：`200 OK`，設定新的 `token` + `sso_refresh` Cookie（舊的 refresh token 用過即失效）。
- 失敗（沒有 refresh token / 已過期 / 已經被用過 / 已登出 / 密碼已重設 / 這次登入已超過最長期限，預設 180 天）：`401 Unauthorized`，這時候才需要導去登入頁重新登入。

```js
async function refreshAccessToken() {
  const csrfToken = await getCsrfToken();
  const res = await fetch(`${API_BASE}/api/auth/refresh`, {
    method: 'POST',
    headers: { 'X-CSRF-TOKEN': csrfToken },
    credentials: 'include',
  });
  return res.ok;
}
```

實務上建議的用法：呼叫任何 `[Authorize]` 端點收到 `401` 時，先嘗試呼叫一次 `/api/auth/refresh`，成功的話原本那個請求重打一次；失敗才真的導去登入頁。這樣使用者的 session 可以撐到 refresh token 的有效期（預設 30 天），不會 60 分鐘沒動作就被踢出去。

```js
// 同一時間只讓一個 refresh 在跑：頁面一次發好幾個請求、同時收到 401 時，
// 大家共用同一次 refresh 的結果，而不是各自拿同一顆 refresh token 去換。
let refreshing = null;
function refreshOnce() {
  refreshing ??= refreshAccessToken().finally(() => { refreshing = null; });
  return refreshing;
}

async function authorizedFetch(url, options = {}) {
  let res = await fetch(url, { ...options, credentials: 'include' });
  if (res.status === 401 && (await refreshOnce())) {
    res = await fetch(url, { ...options, credentials: 'include' }); // 重打一次
  }
  return res;
}
```

> **為什麼要共用同一次 refresh**：refresh token 是一次性的。後端如果發現一顆「已經換掉的」refresh token 又被拿來用，會判定它外流了，把這次登入整個作廢（使用者被登出）。後端有留 30 秒的寬限給「兩個分頁剛好同時 refresh」這種情況，所以偶發的重複不會出事；但不要寫出「每個 401 各自 refresh、失敗就一直重試」的邏輯。`/api/auth/refresh` 回 `401` 就是該導去登入頁了，不要重試。

> `sso_refresh` Cookie 預設只會回給發出它的那個網域（不像 `token` 會共用給整個父網域）。前端直接呼叫 Mini-SSO 的網址就不用管這件事。如果你是把 `/api/auth` 反向代理到前端自己的網域底下，預設情況下這顆 Cookie 會跟著前端網域走、各個前端之間不共用——使用者在 A 站登入後到 B 站，access token 過期時 B 站的 refresh 會回 `401`。要讓各站共用，請後端設定 `COOKIE_REFRESH_DOMAIN`（見 README）。

### 第三方登入（Google / GitHub）

第三方登入**不是**用 fetch/AJAX 呼叫，而是**整頁導向**（跟一般網站的「用 Google 登入」按鈕一樣）：

```html
<a href="http://localhost:12080/api/auth/external/google/login">使用 Google 登入</a>
<a href="http://localhost:12080/api/auth/external/github/login">使用 GitHub 登入</a>
```

或用 JS 導頁：
```js
window.location.href = `${API_BASE}/api/auth/external/google/login`;
```

流程：
1. 使用者點擊連結 → 瀏覽器整頁導向後端 → 後端再導向 Google/GitHub 的授權頁。
2. 使用者在 Google/GitHub 頁面同意授權。
3. Google/GitHub 導回後端的 callback（`/signin-google`、`/signin-github`，這一步前端不用處理）。
4. 後端處理完成後，會設定 `token` Cookie，並把瀏覽器**導向 `Frontend:RedirectUrl` 設定的網址**（例如 `http://localhost:3000/sso/callback`）。
5. 前端在這個 `RedirectUrl` 頁面，此時使用者已經登入完成（Cookie 已經設定好），可以直接呼叫其他需要登入的 API，或導去首頁。

> 第三方登入只接受 provider **驗證過**的 Email。使用者的 Google / GitHub 帳號沒有驗證過的信箱時會登入失敗（後端回 `400`，訊息是 Email 相關），請引導使用者先到該平台驗證信箱。

> `Frontend:RedirectUrl` 是後端環境變數 `FRONTEND_REDIRECT_URL` 設定的，前端**不需要**在網址上帶任何 code/token 參數自己解析，登入狀態已經在 Cookie 裡了。

若某個 provider 尚未設定金鑰，點擊該連結會得到 `503 Service Unavailable`（純文字訊息），前端可以用這個狀態碼判斷「此登入方式尚未開放」並隱藏/停用對應按鈕（可另外呼叫後端提供的健康檢查或在前端硬編碼已知可用清單）。

## 判斷目前是否已登入 / 取得使用者資訊

```
GET /api/auth/me
```
- 已登入：`200 OK`，回傳：
  ```json
  {
    "userId": "ebf680c2-aa39-4503-9112-5da86a14d5d2",
    "userName": "admin",
    "email": "admin@example.com",
    "hasPassword": true,
    "linkedProviders": ["Google", "GitHub"]
  }
  ```
- 未登入（沒有有效的 `token` Cookie）：`401 Unauthorized`。

前端進站時可以先呼叫這支 API：`200` 就代表已登入並直接拿到使用者資料可以渲染；`401` 就導去登入頁。`hasPassword` 可以用來判斷這個帳號是否為「純 SSO 帳號」（沒設密碼），`linkedProviders` 是這個帳號已經綁定的第三方登入清單，可以用來在「帳號設定」頁顯示已連結的登入方式。

```js
const res = await fetch(`${API_BASE}/api/auth/me`, { credentials: 'include' });
if (res.ok) {
  const me = await res.json();
} else {
  // 401，導去登入頁
}
```

## 常見錯誤排查

| 現象 | 可能原因 |
|---|---|
| fetch 一直失敗，Console 出現 CORS 錯誤 | 前端網域沒有加進後端的 `Cors:AllowedOrigins` |
| 登入 API 回 200 但下一支 API 卻 401 | fetch/axios 沒帶 `credentials: 'include'` / `withCredentials: true`；或是正式環境用 HTTP（不是 HTTPS）連線，`Secure` 的 Cookie 瀏覽器不會存 |
| 點擊 Google/GitHub 登入後顯示 `redirect_uri_mismatch` | Google Cloud Console / GitHub OAuth App 裡設定的 callback URL 跟後端實際網址（`http(s)://<host>/signin-google` 或 `/signin-github`）不一致 |
| 點擊登入後端回 503 | 該 provider 尚未設定 `ClientId`/`ClientSecret` |
| 任何 `POST` 端點回 400，訊息是 CSRF 相關 | 沒帶 `X-CSRF-TOKEN` header、沒先呼叫 `GET /api/auth/csrf`，或是 header 的值跟 `XSRF-TOKEN` cookie 的值對不起來（兩者必須完全相等） |
| 登入回 429 | 同一個帳號連續失敗 5 次，或同一個 IP 失敗 20 次，鎖定 10 分鐘，看 `Retry-After` header 決定要等多久。使用者可以改用第三方登入或重設密碼 |
| 註冊 / 重寄驗證碼 / 忘記密碼 回 429 | 會寄信的端點同一個 IP 10 分鐘合計只能 3 次 |
| 註冊或重設密碼回 400，`errors.Password` 有內容 | 密碼不符合規則（見「基本原則」） |
| 帳號檢查（`valid/username`）回 429 | 查得太頻繁（每分鐘 30 次），前端加 debounce |
| 短時間內大量請求後開始回 429（跟上面的登入鎖定無關） | 全站流量保護（依 IP，每 10 秒 30 次），等一下就會恢復 |
| `/api/auth/refresh` 一直回 401 | refresh token 已經用過、已過期、使用者已登出或已重設密碼、或這次登入超過最長期限；這時候應該導去登入頁，不是重試 |
| 使用者反映「用著用著突然被登出」 | 多半是前端同時送出多個 refresh（見上方「為什麼要共用同一次 refresh」），或同一顆 refresh token 真的在別處被使用 |
