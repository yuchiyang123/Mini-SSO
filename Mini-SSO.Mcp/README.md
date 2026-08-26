# Mini-SSO MCP Server

給「要串接 Mini-SSO」的其他專案用的 MCP server。裝上之後，AI 助理（Claude Code / VS Code Copilot / Claude Desktop 等）不用你貼文件進 context，就能直接查到：

- **Resources**：完整 `README.md` / `docs/FRONTEND_INTEGRATION.md` 原文
- **Tool `list_endpoints`**：所有 API 端點摘要表
- **Tool `get_endpoint`**：查單一端點細節（是否需要登入/CSRF、行為、curl 範例）
- **Tool `troubleshoot`**：依症狀/錯誤訊息查常見問題排查表（CORS、CSRF 400、429、redirect_uri_mismatch、502…）
- **Tool `generate_snippet`**：產生指定流程（login/register/logout/refresh/me/external_login）＋語言（javascript-fetch/axios/csharp/python）的可貼上程式碼

## 安裝

### 前置需求

.NET 9 SDK（跟主專案共用同一個 SDK）。不需要主專案在跑，這個 MCP server 只是讀取內嵌的文件內容，不會連線到實際的 Mini-SSO 服務。

### Claude Code

在要串接 Mini-SSO 的專案裡執行（把 `<path-to-mini-sso>` 換成這個 repo 的實際路徑）：

```bash
claude mcp add mini-sso -- dotnet run --project <path-to-mini-sso>/Mini-SSO.Mcp/Mini-SSO.Mcp.csproj
```

或直接編輯該專案的 `.mcp.json`：

```json
{
  "mcpServers": {
    "mini-sso": {
      "type": "stdio",
      "command": "dotnet",
      "args": ["run", "--project", "<path-to-mini-sso>/Mini-SSO.Mcp/Mini-SSO.Mcp.csproj"]
    }
  }
}
```

### VS Code（GitHub Copilot）

在專案的 `.vscode/mcp.json`：

```json
{
  "servers": {
    "mini-sso": {
      "type": "stdio",
      "command": "dotnet",
      "args": ["run", "--project", "<path-to-mini-sso>/Mini-SSO.Mcp/Mini-SSO.Mcp.csproj"]
    }
  }
}
```

### Claude Desktop

在 `claude_desktop_config.json`：

```json
{
  "mcpServers": {
    "mini-sso": {
      "command": "dotnet",
      "args": ["run", "--project", "<path-to-mini-sso>/Mini-SSO.Mcp/Mini-SSO.Mcp.csproj"]
    }
  }
}
```

> 更快的啟動方式：先 `dotnet build -c Release`，再把 `args` 改成直接指向編出來的 dll
> （`["<path>/Mini-SSO.Mcp/bin/Release/net9.0/Mini-SSO.Mcp.dll"]`，`command` 一樣是 `dotnet`），
> 跳過 `dotnet run` 每次啟動都要重新判斷還原的開銷。

## 本機測試

```bash
dotnet build Mini-SSO.Mcp/Mini-SSO.Mcp.csproj
npx @modelcontextprotocol/inspector dotnet Mini-SSO.Mcp/bin/Debug/net9.0/Mini-SSO.Mcp.dll
```

## 維護

這個 server 的內容（`Data/EndpointCatalog.cs`、`Data/TroubleshootingCatalog.cs`、`Data/SnippetGenerator.cs`）是從 `README.md` /
`docs/FRONTEND_INTEGRATION.md` 手動整理出的結構化資料，README 跟 FRONTEND_INTEGRATION.md 本身則是透過內嵌資源（Resources）整份公開。
**改動 API 行為、新增端點、或修掉一個坑之後，記得同步更新這幾個檔案**，不然 AI 查到的會是過期資訊。
