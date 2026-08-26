using System.ComponentModel;
using System.Text;
using MiniSSO.Mcp.Data;
using ModelContextProtocol.Server;

namespace MiniSSO.Mcp.Tools;

[McpServerToolType]
public static class IntegrationTools
{
    [McpServerTool(Name = "list_endpoints")]
    [Description("列出 Mini-SSO 所有 API 端點的摘要（method、path、是否需要登入、是否需要 CSRF token）。想知道某支端點的完整細節請接著呼叫 get_endpoint。")]
    public static string ListEndpoints()
    {
        var sb = new StringBuilder();
        sb.AppendLine("| Method | Path | 說明 | 需要登入 | 需要 CSRF |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var e in EndpointCatalog.All)
        {
            sb.AppendLine($"| {e.Method} | {e.Path} | {e.Summary} | {(e.RequiresAuth ? "是" : "否")} | {(e.RequiresCsrf ? "是" : "否")} |");
        }
        return sb.ToString();
    }

    [McpServerTool(Name = "get_endpoint")]
    [Description("查詢 Mini-SSO 單一 API 端點的完整細節：說明、是否需要登入/CSRF、行為細節、curl 範例。可用完整 path（例如 /api/auth/refresh）或關鍵字（例如 \"refresh\"、\"登出\"）查詢。")]
    public static string GetEndpoint(
        [Description("端點的 path 或關鍵字，例如 \"/api/auth/refresh\"、\"logout\"、\"登出\"")] string pathOrKeyword)
    {
        var endpoint = EndpointCatalog.Find(pathOrKeyword);
        if (endpoint is null)
        {
            return $"找不到符合 \"{pathOrKeyword}\" 的端點。可用 list_endpoints 查看完整清單。";
        }

        var sb = new StringBuilder();
        sb.AppendLine($"## {endpoint.Method} {endpoint.Path}");
        sb.AppendLine();
        sb.AppendLine($"**說明**：{endpoint.Summary}");
        sb.AppendLine($"**需要登入**：{(endpoint.RequiresAuth ? "是（帶有效 token Cookie）" : "否")}");
        sb.AppendLine($"**需要 CSRF token**：{(endpoint.RequiresCsrf ? "是（先呼叫 GET /api/auth/csrf 拿 token，放進 X-CSRF-TOKEN header）" : "否")}");
        sb.AppendLine();
        sb.AppendLine(endpoint.Details);
        if (endpoint.ExampleCurl is not null)
        {
            sb.AppendLine();
            sb.AppendLine("**curl 範例**：");
            sb.AppendLine("```bash");
            sb.AppendLine(endpoint.ExampleCurl);
            sb.AppendLine("```");
        }
        return sb.ToString();
    }

    [McpServerTool(Name = "troubleshoot")]
    [Description("依現象/錯誤訊息查詢 Mini-SSO 常見問題的可能原因與解法，例如 \"CORS 錯誤\"、\"429\"、\"redirect_uri_mismatch\"、\"CSRF 400\"。找不到完全對應時會用關鍵字模糊比對。")]
    public static string Troubleshoot(
        [Description("觀察到的現象或錯誤訊息，例如 \"登入後下一支 API 回 401\"、\"CORS\"、\"502 Bad Gateway\"")] string symptom)
    {
        var matches = TroubleshootingCatalog.Search(symptom);
        if (matches.Count == 0)
        {
            return $"沒有找到符合 \"{symptom}\" 的已知問題。可以換個關鍵字再試，或直接呼叫 troubleshoot 不帶關鍵字看完整清單。";
        }

        var sb = new StringBuilder();
        foreach (var m in matches)
        {
            sb.AppendLine($"## {m.Symptom}");
            sb.AppendLine($"**可能原因**：{m.Cause}");
            sb.AppendLine($"**解法**：{m.Fix}");
            sb.AppendLine();
        }
        return sb.ToString();
    }

    [McpServerTool(Name = "generate_snippet")]
    [Description("產生指定串接流程與語言的範例程式碼，可直接貼上使用。flow 支援：login, register, logout, refresh, me, external_login。" +
                 "language 支援：javascript-fetch, axios, csharp, python（external_login 只有一種通用寫法，language 參數會被忽略）。")]
    public static string GenerateSnippet(
        [Description("串接流程：login / register / logout / refresh / me / external_login")] string flow,
        [Description("程式語言/函式庫：javascript-fetch / axios / csharp / python")] string language,
        [Description("API base URL，預設 http://localhost:5274（本機開發）；Docker 部署預設是 http://localhost:12080")] string apiBase = "http://localhost:5274")
    {
        return SnippetGenerator.Generate(flow, language, apiBase);
    }
}
