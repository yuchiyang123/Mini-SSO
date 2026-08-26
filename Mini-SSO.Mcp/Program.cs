using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

// MCP 協定要求 stdio 一律用 UTF-8。Windows 非英文語系（例如 zh-TW）主控台預設編碼是系統 code page
// （例如 Big5），不是 UTF-8，若不強制指定，回傳的中文內容在 client 端會變成亂碼。
Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
Console.InputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

var builder = Host.CreateApplicationBuilder(args);

// stdio 傳輸：只能往 stdout 寫 JSON-RPC 訊息，所有 log 一定要導去 stderr，
// 不然會把 log 混進協定訊息裡，讓 client 端解析失敗。
builder.Logging.AddConsole(options =>
{
    options.LogToStandardErrorThreshold = LogLevel.Trace;
});

builder.Services
    .AddMcpServer(options =>
    {
        options.ServerInfo = new()
        {
            Name = "mini-sso",
            Version = "1.0.0",
        };
    })
    .WithStdioServerTransport()
    .WithToolsFromAssembly()
    .WithResourcesFromAssembly();

await builder.Build().RunAsync();
