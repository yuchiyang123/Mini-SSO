using System.ComponentModel;
using System.Reflection;
using ModelContextProtocol.Server;

namespace MiniSSO.Mcp.Resources;

[McpServerResourceType]
public static class DocsResources
{
    [McpServerResource(UriTemplate = "minisso://docs/readme", Name = "Mini-SSO README", MimeType = "text/markdown")]
    [Description("Mini-SSO 專案總覽：功能、技術棧、資料模型、認證流程（JWT 撤銷/Refresh Token/CSRF/第三方登入）、部署拓樸、環境變數、已知技術債與踩過的坑。")]
    public static string Readme() => ReadEmbedded("MiniSSO.Docs.README.md");

    [McpServerResource(UriTemplate = "minisso://docs/frontend-integration", Name = "Mini-SSO 前端串接指南", MimeType = "text/markdown")]
    [Description("前端如何串接 Mini-SSO：CSRF 保護、各支 API 的呼叫方式與範例程式碼、第三方登入導向流程、常見錯誤排查表。")]
    public static string FrontendIntegration() => ReadEmbedded("MiniSSO.Docs.FRONTEND_INTEGRATION.md");

    private static string ReadEmbedded(string logicalName)
    {
        var assembly = Assembly.GetExecutingAssembly();
        using var stream = assembly.GetManifestResourceStream(logicalName)
            ?? throw new InvalidOperationException($"找不到內嵌資源：{logicalName}");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
