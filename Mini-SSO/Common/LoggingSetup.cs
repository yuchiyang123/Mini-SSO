using Serilog;
using Serilog.Events;

namespace Mini_SSO.Common
{
    /// <summary>
    /// 記錄層級的規則。獨立成一個方法是為了讓測試可以套用同一份規則、接上自己的
    /// sink 來驗證，而不用把整個服務跑起來。
    /// </summary>
    public static class LoggingSetup
    {
        /// <summary>ASP.NET Core 內建的例外處理 middleware 寫記錄時用的類別名稱。</summary>
        public const string ExceptionHandlerMiddlewareCategory =
            "Microsoft.AspNetCore.Diagnostics.ExceptionHandlerMiddleware";

        public static LoggerConfiguration Configure(LoggerConfiguration configuration) =>
            configuration
                .MinimumLevel.Information()
                .MinimumLevel.Override("Microsoft.AspNetCore", LogEventLevel.Warning)
                // UseExceptionHandler 的 middleware 在把例外交給 GlobalExceptionHandler
                // 「之前」，會先自己記一筆 Error 加完整 stack trace——不管那個例外
                // 是不是預期內的。結果是每一次密碼打錯、每一次被限流，記錄裡都多一段
                // 跟真正的程式錯誤長得一模一樣的 ERR，真的出事時反而找不到。
                // 要記什麼、記到哪個層級由 GlobalExceptionHandler 決定（預期內的拒絕
                // 記一行 Information，其餘記 Error 加例外），所以把 middleware 自己那
                // 一筆關掉。只關這一個類別：Kestrel 等其他地方的錯誤照常記錄。
                .MinimumLevel.Override(ExceptionHandlerMiddlewareCategory, LogEventLevel.Fatal)
                .Enrich.FromLogContext();
    }
}
